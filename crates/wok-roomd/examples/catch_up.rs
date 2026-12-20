//! A complete loopback consumer with a disposable node and a throwaway
//! identity. Run with cargo run -p wok-roomd --example catch_up.
#[cfg(unix)]
mod demo {
    use futures_util::{SinkExt, StreamExt};
    use nostr::{
        event::{Event, EventBuilder, FinalizeEvent, Kind, Tag},
        key::Keys,
        types::Timestamp,
    };
    use serde_json::{Value, json};
    use std::{collections::BTreeSet, path::Path, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
    use wok_roomd::host::{self, Args};

    type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    async fn send(socket: &mut Socket, frame: Value) -> Result<()> {
        socket.send(Message::Text(frame.to_string().into())).await?;
        Ok(())
    }

    async fn receive(socket: &mut Socket) -> Result<Value> {
        while let Some(message) = socket.next().await {
            match message? {
                Message::Text(text) => return Ok(serde_json::from_str(&text)?),
                Message::Ping(_) => socket.flush().await?,
                Message::Close(_) => break,
                _ => (),
            }
        }
        Err("disconnected, restart catch-up".into())
    }

    /// Start live first. Keep separate ids so live events can interleave with
    /// history. An application would persist each verified event idempotently.
    async fn catch_up(socket: &mut Socket, seen: &mut BTreeSet<String>) -> Result<()> {
        send(socket, json!(["REQ","live",{"kinds":[1460],"limit":0}])).await?;
        if receive(socket).await? != json!(["EOSE", "live"]) {
            return Err("subscription refused".into());
        }
        send(socket, json!(["PAGE","past",{"kinds":[1460],"limit":2}])).await?;
        loop {
            let frame = receive(socket).await?;
            match (frame[0].as_str(), frame[1].as_str()) {
                (Some("EVENT"), Some("past" | "live")) => {
                    let event: Event = serde_json::from_value(frame[2].clone())?;
                    event.verify()?;
                    if event.kind.as_u16() != 1460 {
                        return Err("unexpected kind".into());
                    }
                    if seen.insert(event.id.to_hex()) {
                        println!("accepted {}", event.id);
                    }
                }
                (Some("END"), Some("past")) if frame[2] == true => {
                    send(socket, json!(["NEXT", "past"])).await?;
                }
                (Some("END"), Some("past")) if frame[2] == false => return Ok(()),
                (Some("NOTICE"), _) => {
                    return Err("paging unavailable or interrupted, history incomplete".into());
                }
                _ => return Err("no confirmed end of history".into()),
            }
        }
    }

    async fn run_client(url: &str, control: &Path) -> Result<()> {
        let keys = Keys::generate();
        let room = "07".repeat(32);
        let author = keys.public_key().to_hex();
        let time = Timestamp::now();
        let ends = time.as_secs() + 600;
        let mut supervisor = loop {
            match UnixStream::connect(control).await {
                Ok(stream) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(error) => return Err(error.into()),
            }
        };
        let sync = json!({
            "v": 1,
            "op": "sync",
            "rooms": [{"room": room, "inviter": author, "ends": ends}],
            "grants": [{
                "room": room,
                "device": author,
                "expires": ends,
                "read": true,
                "write": true
            }]
        });
        supervisor.write_all(sync.to_string().as_bytes()).await?;
        supervisor.shutdown().await?;
        let mut reply = Vec::new();
        supervisor.read_to_end(&mut reply).await?;
        assert_eq!(serde_json::from_slice::<Value>(&reply)?["ok"], true);

        let (mut socket, _) = connect_async(url).await?;
        let challenge = receive(&mut socket).await?;
        assert_eq!(challenge[0], "AUTH");
        let auth = EventBuilder::new(Kind::from(22242u16), "")
            .tag(Tag::parse([
                "challenge",
                challenge[1].as_str().ok_or("missing challenge")?,
            ])?)
            .tag(Tag::parse(["relay", url])?)
            .tag(Tag::parse(["room", room.as_str()])?)
            .tag(Tag::parse(["mode", "room"])?)
            .finalize(&keys)?;
        send(&mut socket, json!(["AUTH", auth])).await?;
        assert_eq!(receive(&mut socket).await?[2], true);
        let mut expected = BTreeSet::new();
        for n in 0..5 {
            let event = EventBuilder::new(Kind::from(1460u16), n.to_string())
                .custom_created_at(time)
                .tag(Tag::expiration(Timestamp::from_secs(ends)))
                .finalize(&keys)?;
            expected.insert(event.id.to_hex());
            send(&mut socket, json!(["EVENT", event])).await?;
            assert_eq!(receive(&mut socket).await?[2], true);
        }
        // One event is already present from a previous connection.
        let mut seen = BTreeSet::from([expected.first().unwrap().clone()]);
        catch_up(&mut socket, &mut seen).await?;
        assert_eq!(seen, expected);
        println!("All five events recovered across three pages");
        socket.close(None).await?;
        Ok(())
    }

    pub fn run() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let listen = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let url = format!("ws://{listen}/events");
        let control = dir.path().join("private/control.sock");
        let args = Args {
            data: dir.path().join("data"),
            control: control.clone(),
            listen,
            url: url.clone(),
            max_bytes: 1_048_576,
            min_free_bytes: 0,
            max_rooms: 1,
            max_connections: 4,
            local_test: true,
        };
        // The example owns the entire runtime. Dropping it closes the fixture
        // and all connections before the temporary directory is removed.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let client = run_client(&url, &control);
            tokio::select! {
                result = host::run(args) => {
                    result?;
                    Err("relay stopped".into())
                }
                result = tokio::time::timeout(Duration::from_secs(10), client) => result?,
            }
        })
    }
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    demo::run()
}
#[cfg(not(unix))]
fn main() {
    eprintln!("The local room relay needs Unix sockets");
}
