//! `wokd` holding the most connections its configuration allows. In a file
//! of its own because both ends of every socket are in the test's process:
//! it opens over 512 files.

use std::path::Path;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::event::{EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::key::Keys;
use nostr::nips::nip19::ToBech32;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{Error, Message};
use wok_ws::PATH;
use wokd::{Config, serve};

const CONNECTIONS: usize = 256;

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn config(dir: &Path, url: &str, members: &[&Keys]) -> Config {
    let members = members
        .iter()
        .map(|keys| format!("\"{}\"", keys.public_key().to_bech32().unwrap()))
        .collect::<Vec<_>>()
        .join(", ");
    Config::from_toml(&format!(
        "url = \"{url}\"\ndata_dir = '{}'\nmax_store_bytes = 67108864\nmin_free_bytes = 0\n\
         max_connections = {CONNECTIONS}\nmembers = [{members}]\n",
        dir.display()
    ))
    .unwrap()
}

async fn send(socket: &mut Socket, frame: Value) {
    let text = frame.to_string();
    socket.send(Message::Text(text.into())).await.unwrap();
}

/// The next text frame, or `None` once the relay has closed the socket.
async fn receive(socket: &mut Socket) -> Option<Value> {
    timeout(Duration::from_secs(20), async {
        loop {
            match socket.next().await? {
                Ok(Message::Text(text)) => return Some(serde_json::from_str(&text).unwrap()),
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    })
    .await
    .expect("a frame within twenty seconds")
}

/// A connection signed in as `keys`, or `None` if they are not a member.
async fn sign_in(url: &str, keys: &Keys) -> Option<Socket> {
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let challenge = receive(&mut socket).await.unwrap();
    let event = EventBuilder::new(Kind::from(22242), "")
        .tags([
            Tag::parse(["relay", url]).unwrap(),
            Tag::parse(["challenge", challenge[1].as_str().unwrap()]).unwrap(),
        ])
        .finalize(keys)
        .unwrap();
    send(&mut socket, json!(["AUTH", event])).await;
    (receive(&mut socket).await?[2] == true).then_some(socket)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_on_every_connection_survive_a_reload_and_receive_a_publish() {
    let dir = TempDir::new().unwrap();
    let (alice, bob) = (Keys::generate(), Keys::generate());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}{PATH}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    let running = config(dir.path(), &url, &[&alice]);
    let relay = tokio::spawn(serve(running, listener, reloads, async move {
        let _ = stopped.await;
    }));

    let mut readers = Vec::new();
    for _ in 1..CONNECTIONS {
        let mut reader = sign_in(&url, &alice).await.expect("a member");
        send(&mut reader, json!(["REQ", "all", {"kinds": [1]}])).await;
        assert_eq!(receive(&mut reader).await.unwrap()[0], "EOSE");
        readers.push(reader);
    }

    // Every open connection has its key checked again after a reload that
    // changes the members. The last connection is Bob's, once he is one.
    let next = config(dir.path(), &url, &[&alice, &bob]);
    reload.send(Ok(next)).await.unwrap();
    let mut writer = timeout(Duration::from_secs(10), async {
        loop {
            if let Some(socket) = sign_in(&url, &bob).await {
                return socket;
            }
        }
    })
    .await
    .expect("the reload admits Bob");
    match tokio_tungstenite::connect_async(url.as_str()).await {
        Err(Error::Http(response)) => assert_eq!(response.status(), 503),
        other => panic!("connection {} was not refused: {other:?}", CONNECTIONS + 1),
    }

    let note = EventBuilder::new(Kind::TextNote, "to everyone")
        .finalize(&bob)
        .unwrap();
    send(&mut writer, json!(["EVENT", note])).await;
    assert_eq!(receive(&mut writer).await.unwrap()[2], true);
    for (index, reader) in readers.iter_mut().enumerate() {
        let frame = receive(reader).await.expect("still connected");
        assert_eq!(frame[0], "EVENT", "reader {index}: {frame}");
        assert_eq!(frame[2]["id"], note.id.to_hex(), "reader {index}");
    }

    stop.send(()).unwrap();
    timeout(Duration::from_secs(15), relay)
        .await
        .expect("the relay stops")
        .unwrap()
        .unwrap();
}
