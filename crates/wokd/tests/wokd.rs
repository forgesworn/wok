//! `wokd` end to end: a configuration parsed as the binary parses it, served
//! through the same entry point, and driven by a stock client and by raw
//! sockets.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::event::{Event, EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::filter::Filter;
use nostr::key::Keys;
use nostr::nips::nip19::ToBech32;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use wok_ws::PATH;
use wokd::{Config, RemoveError, RunError, Target, serve};

#[cfg(unix)]
#[path = "support/container.rs"]
mod container;

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// How long a test waits for what the relay or a client must do in the end:
/// far longer than either needs, because a busy machine can stall for
/// seconds. Keep it under 30 seconds. The relay looks again at each member's
/// access that often, so a longer wait would pass a reload that left a
/// removed member connected.
const PATIENCE: Duration = Duration::from_secs(20);

/// What a client is told, from its AUTH on, when it named an address other
/// than `url`.
const WRONG_ADDRESS: &str = "restricted: authentication was for a different relay address; \
                             check the address with the operator";

struct Running {
    url: String,
    config: Config,
    reload: mpsc::Sender<Result<Config, String>>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), RunError>>,
}

impl Running {
    /// Hand the relay its configuration again, with `members` as the group,
    /// as the binary does on SIGHUP.
    async fn reload(&self, members: &[&Keys]) {
        let text = config_text(&self.config.data_dir, members, &self.url, "");
        let next = Config::from_toml(&text).expect("a valid configuration");
        self.reload
            .send(Ok(next))
            .await
            .expect("the relay takes reloads");
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        timeout(Duration::from_secs(10), self.task)
            .await
            .expect("the server drains on shutdown")
            .expect("the server task")
            .expect("the server stops cleanly");
    }
}

async fn start(dir: &Path, members: &[&Keys]) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}{PATH}", listener.local_addr().unwrap());
    start_at(dir, members, listener, url).await
}

async fn restart(dir: &Path, members: &[&Keys], url: &str) -> Running {
    let address = url
        .strip_prefix("ws://")
        .and_then(|value| value.split('/').next())
        .expect("a local WebSocket address");
    let listener = TcpListener::bind(address).await.unwrap();
    start_at(dir, members, listener, url.to_owned()).await
}

/// [`start`] on `listener`, with `url` as the address clients name.
async fn start_at(dir: &Path, members: &[&Keys], listener: TcpListener, url: String) -> Running {
    start_at_with(dir, members, listener, url, "").await
}

/// [`start`], with `extra` appended to the configuration.
async fn start_with(dir: &Path, members: &[&Keys], extra: &str) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}{PATH}", listener.local_addr().unwrap());
    start_at_with(dir, members, listener, url, extra).await
}

async fn start_at_with(
    dir: &Path,
    members: &[&Keys],
    listener: TcpListener,
    url: String,
    extra: &str,
) -> Running {
    start_text(&config_text(dir, members, &url, extra), listener, url).await
}

/// Start a relay from a configuration file's text.
async fn start_text(text: &str, listener: TcpListener, url: String) -> Running {
    let config = Config::from_toml(text).expect("a valid configuration");
    let (stop, stopped) = oneshot::channel();
    let (reload, reloads) = mpsc::channel(1);
    let task = tokio::spawn(serve(config.clone(), listener, reloads, async move {
        let _ = stopped.await;
    }));
    Running {
        url,
        config,
        reload,
        stop,
        task,
    }
}

/// A configuration file's text: `members` as the group, `url` as the
/// address clients name, the store in `dir`, and `extra` appended.
fn config_text(dir: &Path, members: &[&Keys], url: &str, extra: &str) -> String {
    let members = members
        .iter()
        .map(|keys| format!("\"{}\"", keys.public_key().to_bech32().unwrap()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "url = \"{url}\"\ndata_dir = '{}'\nmax_store_bytes = 67108864\n\
         min_free_bytes = 0\nmembers = [{members}]\n{extra}",
        dir.display()
    )
}

/// Read until the relay closes the socket: the text frames before the close,
/// and the close code.
async fn until_closed(socket: &mut Socket) -> (Vec<Value>, Option<u16>) {
    let mut frames = Vec::new();
    loop {
        match timeout(PATIENCE, socket.next())
            .await
            .expect("the relay closes the socket")
        {
            Some(Ok(Message::Text(text))) => frames.push(serde_json::from_str(&text).unwrap()),
            Some(Ok(Message::Close(frame))) => {
                return (frames, frame.map(|frame| u16::from(frame.code)));
            }
            Some(Ok(_)) => {}
            other => panic!("the socket ended without a close frame: {other:?}"),
        }
    }
}

/// A plain HTTP GET to the relay's address, as a browser's `fetch` sends
/// it: the status code, the header block in lower case, and the body.
async fn http_get(url: &str, accept: &str) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let address = url
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let mut stream = tokio::net::TcpStream::connect(&address).await.unwrap();
    let request = format!(
        "GET {PATH} HTTP/1.1\r\nHost: {address}\r\nAccept: {accept}\r\n\
         Origin: https://client.example\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut response))
        .await
        .expect("the relay answers")
        .unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").expect("an HTTP response");
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_owned())
}

/// A WebSocket proxy in front of `upstream`, counting the AUTH frames its
/// clients send: its address, and the count.
async fn counting_proxy(upstream: String) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}{PATH}", listener.local_addr().unwrap());
    let auths = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&auths);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let upstream = upstream.clone();
            let counted = Arc::clone(&counted);
            tokio::spawn(async move {
                let Ok(client) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let Ok((relay, _)) = tokio_tungstenite::connect_async(upstream.as_str()).await
                else {
                    return;
                };
                let (mut to_client, mut from_client) = client.split();
                let (mut to_relay, mut from_relay) = relay.split();
                let up = async {
                    while let Some(Ok(message)) = from_client.next().await {
                        if let Message::Text(text) = &message
                            && text.as_str().starts_with("[\"AUTH\"")
                        {
                            counted.fetch_add(1, Ordering::SeqCst);
                        }
                        if to_relay.send(message).await.is_err() {
                            break;
                        }
                    }
                };
                let down = async {
                    while let Some(Ok(message)) = from_relay.next().await {
                        if to_client.send(message).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::select! {
                    () = up => {}
                    () = down => {}
                }
            });
        }
    });
    (url, auths)
}

fn note(keys: &Keys, text: &str) -> Event {
    EventBuilder::new(Kind::TextNote, text)
        .finalize(keys)
        .unwrap()
}

async fn receive(socket: &mut Socket) -> Value {
    loop {
        let message = timeout(PATIENCE, socket.next())
            .await
            .expect("the relay replies")
            .expect("the socket is open")
            .expect("a frame");
        if let Message::Text(text) = message {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

/// The next frame that is not an AUTH challenge, and how many challenges
/// came before it.
async fn reply_past_challenges(socket: &mut Socket) -> (Value, usize) {
    let mut challenges = 0;
    loop {
        let frame = receive(socket).await;
        if frame[0] == "AUTH" {
            challenges += 1;
            continue;
        }
        return (frame, challenges);
    }
}

/// The next text frame within `wait`, if any.
async fn next_within(socket: &mut Socket, wait: Duration) -> Option<Value> {
    timeout(wait, async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Text(text))) => return serde_json::from_str(&text).ok(),
                Some(Ok(_)) => continue,
                _ => return None,
            }
        }
    })
    .await
    .ok()
    .flatten()
}

async fn send(socket: &mut Socket, value: Value) {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

/// Connect and read the AUTH challenge.
async fn connect(url: &str) -> (Socket, String) {
    let (socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    challenged(socket).await
}

/// [`connect`], once a relay that is still starting listens on `url`.
async fn connect_once_listening(url: &str) -> (Socket, String) {
    let socket = timeout(PATIENCE, async {
        loop {
            if let Ok((socket, _)) = tokio_tungstenite::connect_async(url).await {
                return socket;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the relay never listened on {url}"));
    challenged(socket).await
}

/// `socket`, just connected, and the AUTH challenge the relay sends on it.
async fn challenged(mut socket: Socket) -> (Socket, String) {
    let challenge = receive(&mut socket).await;
    assert_eq!(challenge[0], "AUTH");
    (socket, challenge[1].as_str().unwrap().to_owned())
}

/// Send AUTH as `keys`; the OK frame.
async fn auth(socket: &mut Socket, url: &str, challenge: &str, keys: &Keys) -> Value {
    let event = EventBuilder::new(Kind::from(22242), "")
        .tags([
            Tag::parse(["relay", url]).unwrap(),
            Tag::parse(["challenge", challenge]).unwrap(),
        ])
        .finalize(keys)
        .unwrap();
    send(socket, json!(["AUTH", event])).await;
    receive(socket).await
}

async fn member(url: &str, keys: &Keys) -> Socket {
    let (mut socket, challenge) = connect(url).await;
    let ok = auth(&mut socket, url, &challenge, keys).await;
    assert_eq!(ok[2], true, "a member authenticates: {ok}");
    socket
}

/// Send `event` and return the reply to it, passing over any live EVENT
/// frame: a subscription that `query` opened stays open after its EOSE, and
/// the writer answers an event before it announces it, so an event stored
/// just before a query may still come live after it.
async fn publish(socket: &mut Socket, event: &Event) -> Value {
    send(socket, json!(["EVENT", event])).await;
    loop {
        let frame = receive(socket).await;
        if frame[0] != "EVENT" {
            return frame;
        }
    }
}

/// The events a REQ returns before EOSE (or the CLOSED frame instead).
async fn query(socket: &mut Socket, filter: Value) -> Result<Vec<Value>, Value> {
    send(socket, json!(["REQ", "q", filter])).await;
    let mut events = Vec::new();
    loop {
        let frame = receive(socket).await;
        match frame[0].as_str() {
            Some("EVENT") => events.push(frame[2].clone()),
            Some("EOSE") => return Ok(events),
            _ => return Err(frame),
        }
    }
}

#[tokio::test]
async fn a_member_publishes_and_reads_back_with_a_stock_client() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let client = nostr_sdk::client::Client::builder()
        .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(
            alice.clone(),
        ))
        .build();
    client.add_relay(server.url.as_str()).await.unwrap();
    client.connect().await;
    let event = note(&alice, "for the group");
    let mut sent = false;
    for _ in 0..8 {
        if let Ok(Ok(output)) = timeout(Duration::from_secs(3), client.send_event(&event)).await
            && !output.success.is_empty()
        {
            sent = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        sent,
        "a stock client authenticates as a member and publishes"
    );
    let events = client
        .fetch_events(Filter::new().id(event.id))
        .timeout(PATIENCE)
        .await
        .expect("a member's fetch is answered");
    assert!(events.iter().any(|e| e.id == event.id));
    client.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn a_stock_client_with_a_refused_key_signs_once_and_its_publish_fails() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let bob = Keys::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("ws://{}{PATH}", listener.local_addr().unwrap());
    let (url, auths) = counting_proxy(upstream).await;
    let server = start_at(tmp.path(), &[&alice], listener, url.clone()).await;
    let client = nostr_sdk::client::Client::builder()
        .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(
            bob.clone(),
        ))
        .build();
    client.add_relay(url.as_str()).await.unwrap();
    client.connect().await;
    // The relay challenges on connect and the client answers it unasked.
    timeout(PATIENCE, async {
        while auths.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the client answers the first challenge");

    let event = note(&bob, "let me in");
    let output = timeout(PATIENCE, client.send_event(&event))
        .await
        .expect("a refused key's publish ends");
    eprintln!("refused key's publish: {output:?}");
    let failure = match output {
        Ok(output) => {
            assert!(output.success.is_empty(), "nothing was stored");
            output.failed.into_values().collect::<Vec<_>>().join("; ")
        }
        Err(error) => error.to_string(),
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    let signed = auths.load(Ordering::SeqCst);
    eprintln!("AUTH frames the client sent: {signed}");
    assert!(failure.contains("restricted:"), "{failure}");
    assert_eq!(signed, 1, "a refused key is not prompted to sign again");
    client.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn an_auth_naming_another_url_is_final_and_the_same_challenge_still_works() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let (mut socket, challenge) = connect(&server.url).await;
    let refused = auth(
        &mut socket,
        "wss://elsewhere.example/events",
        &challenge,
        &alice,
    )
    .await;
    assert_eq!(refused[2], false, "{refused}");
    assert_eq!(refused[3], WRONG_ADDRESS);
    // Had a replacement challenge been sent, it would come before this.
    let closed = query(&mut socket, json!({"kinds": [1]})).await.unwrap_err();
    assert_eq!(closed, json!(["CLOSED", "q", WRONG_ADDRESS]));
    let accepted = auth(&mut socket, &server.url, &challenge, &alice).await;
    assert_eq!(accepted[0], "OK", "no replacement challenge: {accepted}");
    assert_eq!(accepted[2], true, "{accepted}");
    drop(socket);
    server.stop().await;
}

#[tokio::test]
async fn a_stock_client_naming_another_url_signs_once_and_is_told_why_it_fails() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("ws://{}{PATH}", listener.local_addr().unwrap());
    let (url, auths) = counting_proxy(upstream).await;
    // `url` is not the address the client connects to, so every AUTH it
    // signs names another relay.
    let server = start_at(
        tmp.path(),
        &[&alice],
        listener,
        "wss://relay.example/events".to_owned(),
    )
    .await;
    let client = nostr_sdk::client::Client::builder()
        .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(
            alice.clone(),
        ))
        .build();
    client.add_relay(url.as_str()).await.unwrap();
    client.connect().await;
    timeout(PATIENCE, async {
        while auths.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the client answers the first challenge");
    // Without the final refusal, a stock client signed 120 within a fifth
    // of a second, until the frame allowance closed the connection.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let signed = auths.load(Ordering::SeqCst);
    eprintln!("AUTH frames the client sent: {signed}");
    assert_eq!(
        signed, 1,
        "a client naming another URL is not prompted again"
    );
    // Told `auth-required:`, this client would wait for a sign-in that never
    // comes: a publish then failed with a timeout, and a read came back
    // empty when its time was up, as if there were nothing to read.
    let relay = client.relay(url.as_str()).await.unwrap().unwrap();
    let event = note(&alice, "is anyone there?");
    let sent = relay.send_event(&event).await.unwrap_err().to_string();
    eprintln!("publish: {sent}");
    assert!(sent.contains(WRONG_ADDRESS), "{sent}");
    let read = relay
        .fetch_events(Filter::new().kind(Kind::TextNote))
        .timeout(PATIENCE)
        .await;
    eprintln!("read: {read:?}");
    let read = read.unwrap_err().to_string();
    assert!(read.contains(WRONG_ADDRESS), "{read}");
    client.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn before_auth_a_read_is_refused_with_the_nip42_prefix() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let (mut socket, _) = connect(&server.url).await;
    let closed = query(&mut socket, json!({"kinds": [1]})).await.unwrap_err();
    assert_eq!(closed[0], "CLOSED");
    assert!(
        closed[2].as_str().unwrap().starts_with("auth-required:"),
        "{closed}"
    );
    drop(socket);
    server.stop().await;
}

#[tokio::test]
async fn an_authenticated_non_member_gets_nothing_on_the_wire() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let bob = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let mut alice_socket = member(&server.url, &alice).await;
    let stored = note(&alice, "members only");
    assert_eq!(publish(&mut alice_socket, &stored).await[2], true);

    let (mut bob_socket, challenge) = connect(&server.url).await;
    let refused = auth(&mut bob_socket, &server.url, &challenge, &bob).await;
    eprintln!("non-member AUTH: {refused}");
    assert_eq!(refused[2], false);
    assert!(
        refused[3].as_str().unwrap().starts_with("restricted:"),
        "{refused}"
    );

    // What a stock client sees next: each EVENT after the refused AUTH is
    // refused as restricted, with no fresh challenge to sign.
    for round in 0..3 {
        send(&mut bob_socket, json!(["EVENT", note(&bob, "let me in")])).await;
        let (reply, challenges) = reply_past_challenges(&mut bob_socket).await;
        eprintln!("non-member EVENT, round {round}: {challenges} new challenge(s), then {reply}");
        assert_eq!(challenges, 0, "no challenge invites the key to try again");
        assert_eq!(reply[0], "OK");
        assert_eq!(reply[2], false);
        assert_eq!(reply[3], "restricted: this key has no sheltered access");
    }
    send(&mut bob_socket, json!(["REQ", "q", {"kinds": [1]}])).await;
    let (read, challenges) = reply_past_challenges(&mut bob_socket).await;
    eprintln!("non-member REQ: {challenges} new challenge(s), then {read}");
    assert_eq!(challenges, 0);
    assert_eq!(
        read[0], "CLOSED",
        "a non-member's REQ is closed, not answered"
    );
    assert_eq!(read[2], "restricted: this key has no sheltered access");
    send(&mut bob_socket, json!(["COUNT", "c", {"kinds": [1]}])).await;
    let (counted, challenges) = reply_past_challenges(&mut bob_socket).await;
    eprintln!("non-member COUNT: {challenges} new challenge(s), then {counted}");
    assert_eq!(counted[0], "CLOSED");
    send(
        &mut bob_socket,
        json!(["NEG-OPEN", "n", {"kinds": [1]}, "61"]),
    )
    .await;
    let (reconciled, challenges) = reply_past_challenges(&mut bob_socket).await;
    eprintln!("non-member NEG-OPEN: {challenges} new challenge(s), then {reconciled}");
    assert_eq!(reconciled[0], "NEG-ERR");

    // Live: a member's new event never reaches the non-member.
    let later = note(&alice, "still members only");
    assert_eq!(publish(&mut alice_socket, &later).await[2], true);
    let leaked = next_within(&mut bob_socket, Duration::from_millis(500)).await;
    assert!(
        !leaked.as_ref().is_some_and(|frame| frame[0] == "EVENT"),
        "no event reaches a non-member: {leaked:?}"
    );
    drop(bob_socket);
    drop(alice_socket);
    server.stop().await;
}

#[tokio::test]
async fn after_a_refused_key_a_member_authenticates_on_the_same_socket() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let bob = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let (mut socket, challenge) = connect(&server.url).await;
    let refused = auth(&mut socket, &server.url, &challenge, &bob).await;
    assert_eq!(refused[2], false, "{refused}");
    // The refusal sent no new challenge: the first one is still current.
    let accepted = auth(&mut socket, &server.url, &challenge, &alice).await;
    assert_eq!(accepted[2], true, "{accepted}");
    let stored = note(&alice, "after all");
    assert_eq!(publish(&mut socket, &stored).await[2], true);
    drop(socket);
    server.stop().await;
}

#[tokio::test]
async fn strangers_holding_every_connection_do_not_keep_a_member_out() {
    let dir = TempDir::new().unwrap();
    let alice = Keys::generate();
    let relay = start(dir.path(), &[&alice]).await;
    // The oldest signs in with a key the relay refuses, which keeps no place.
    // The others say nothing.
    let (mut refused, challenge) = connect(&relay.url).await;
    let reply = auth(&mut refused, &relay.url, &challenge, &Keys::generate()).await;
    assert_eq!(reply[2], false, "{reply}");
    let mut strangers = vec![refused];
    for _ in 1..32 {
        strangers.push(connect(&relay.url).await.0);
    }

    let mut socket = member(&relay.url, &alice).await;
    let stored = publish(&mut socket, &note(&alice, "let in")).await;
    assert_eq!(stored[2], true, "{stored}");
    let _another = member(&relay.url, &alice).await;

    // The two oldest made way, told to come back later. No other did.
    for stranger in &mut strangers[..2] {
        let (frames, code) = until_closed(stranger).await;
        assert!(frames.is_empty(), "{frames:?}");
        assert_eq!(code, Some(1013));
    }
    for stranger in &mut strangers[2..] {
        send(stranger, json!(["COUNT", "c", {}])).await;
        assert_eq!(receive(stranger).await[0], "CLOSED", "still served");
    }
    relay.stop().await;
}

#[tokio::test]
async fn members_holding_every_connection_keep_their_places() {
    let dir = TempDir::new().unwrap();
    let alice = Keys::generate();
    let relay = start_with(dir.path(), &[&alice], "max_connections = 2").await;
    let mut first = member(&relay.url, &alice).await;
    let mut second = member(&relay.url, &alice).await;
    match tokio_tungstenite::connect_async(relay.url.as_str()).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), 503);
        }
        other => panic!("a third connection was not refused: {other:?}"),
    }
    for socket in [&mut first, &mut second] {
        assert!(query(socket, json!({"kinds": [1]})).await.is_ok());
    }
    relay.stop().await;
}

#[tokio::test]
async fn a_member_may_store_an_event_signed_by_any_key() {
    // Pinned, not endorsed: the sheltered door keeps events under any outer
    // key (gift wraps need it), and NIP-09 deletion is its author's alone, so
    // nobody can delete such an event over the protocol.
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let carol = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let mut socket = member(&server.url, &alice).await;
    let foreign = note(&carol, "signed outside the group");
    let ok = publish(&mut socket, &foreign).await;
    assert_eq!(ok[2], true, "{ok}");
    let found = query(&mut socket, json!({"ids": [foreign.id.to_hex()]}))
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    drop(socket);
    server.stop().await;
}

/// Alice uses all the room she can, her own and what other keys share, and
/// Bob's own events are still stored.
#[tokio::test]
async fn a_member_who_fills_all_they_can_leaves_room_for_the_others() {
    const KEY_FULL: &str =
        "restricted: this key's storage limit is reached; existing events retained";
    const SHARED_FULL: &str =
        "restricted: the storage for guests and other keys is full; existing events retained";
    let dir = TempDir::new().unwrap();
    let (alice, bob) = (Keys::generate(), Keys::generate());
    let start = || async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}{PATH}", listener.local_addr().unwrap());
        let extra = "max_member_bytes = 1048576";
        let text = config_text(dir.path(), &[&alice, &bob], &url, extra)
            .replace("max_store_bytes = 67108864", "max_store_bytes = 8388608");
        start_text(&text, listener, url).await
    };
    let large = |keys: &Keys, n: usize| note(keys, &format!("{n}{}", "x".repeat(200_000)));
    let refused = |reply: Value, reason: &str| {
        assert_eq!(reply[2], false, "{reply}");
        assert_eq!(reply[3], reason);
    };

    let server = start().await;
    let mut socket = member(&server.url, &alice).await;
    let first = large(&alice, 0);
    assert_eq!(publish(&mut socket, &first).await[2], true);
    for n in 1..5 {
        assert_eq!(publish(&mut socket, &large(&alice, n)).await[2], true);
    }
    refused(publish(&mut socket, &large(&alice, 5)).await, KEY_FULL);
    let mut others = 0;
    let last = loop {
        let reply = publish(&mut socket, &large(&Keys::generate(), others)).await;
        if reply[2] == false {
            break reply;
        }
        others += 1;
        assert!(others < 40, "nothing refuses other keys' events");
    };
    refused(last, SHARED_FULL);
    assert!(
        others > 20,
        "only {others} events signed by other keys fitted"
    );
    drop(socket);
    server.stop().await;

    // What Alice has stored is counted again after a restart.
    let server = start().await;
    let mut socket = member(&server.url, &alice).await;
    refused(publish(&mut socket, &large(&alice, 6)).await, KEY_FULL);

    let mut bobs = member(&server.url, &bob).await;
    for n in 0..5 {
        assert_eq!(publish(&mut bobs, &large(&bob, n)).await[2], true);
    }
    refused(publish(&mut bobs, &large(&bob, 5)).await, KEY_FULL);
    let foreign = note(&Keys::generate(), "short");
    refused(publish(&mut bobs, &foreign).await, SHARED_FULL);

    // Deleting an event of her own makes room for another.
    let deletion = EventBuilder::new(Kind::EventDeletion, "")
        .tag(Tag::event(first.id))
        .finalize(&alice)
        .unwrap();
    assert_eq!(publish(&mut socket, &deletion).await[2], true);
    assert_eq!(publish(&mut socket, &large(&alice, 7)).await[2], true);
    server.stop().await;
}

#[tokio::test]
async fn a_restart_keeps_the_events_and_drops_a_removed_member() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let bob = Keys::generate();
    let server = start(tmp.path(), &[&alice, &bob]).await;
    let mut socket = member(&server.url, &bob).await;
    let kept = note(&bob, "before the restart");
    assert_eq!(publish(&mut socket, &kept).await[2], true);
    drop(socket);
    server.stop().await;

    // Bob is taken out of the list.
    let server = start(tmp.path(), &[&alice]).await;
    let mut socket = member(&server.url, &alice).await;
    let found = query(&mut socket, json!({"ids": [kept.id.to_hex()]}))
        .await
        .unwrap();
    assert_eq!(found.len(), 1, "an acknowledged event survives the restart");
    let (mut bob_socket, challenge) = connect(&server.url).await;
    let refused = auth(&mut bob_socket, &server.url, &challenge, &bob).await;
    assert_eq!(refused[2], false, "a removed member is refused: {refused}");
    drop(bob_socket);
    drop(socket);
    server.stop().await;
}

#[tokio::test]
async fn a_reload_closes_a_removed_members_connection_and_admits_an_added_one() {
    let tmp = TempDir::new().unwrap();
    let (alice, bob, carol) = (Keys::generate(), Keys::generate(), Keys::generate());
    let server = start(tmp.path(), &[&alice, &carol]).await;
    let mut alice_socket = member(&server.url, &alice).await;
    assert!(
        query(&mut alice_socket, json!({"kinds": [1]}))
            .await
            .unwrap()
            .is_empty()
    );
    let mut carol_socket = member(&server.url, &carol).await;
    assert!(
        query(&mut carol_socket, json!({"kinds": [1]}))
            .await
            .unwrap()
            .is_empty()
    );

    // Alice out, Bob in, in one reload, with no restart.
    server.reload(&[&bob, &carol]).await;
    let (frames, code) = until_closed(&mut alice_socket).await;
    assert_eq!(
        frames,
        vec![json!([
            "CLOSED",
            "q",
            "restricted: sheltered authority changed"
        ])],
        "the removed member's subscription is closed, then its connection"
    );
    assert_eq!(code, Some(1008));

    let mut bob_socket = member(&server.url, &bob).await;
    let after = note(&bob, "after the reload");
    assert_eq!(publish(&mut bob_socket, &after).await[2], true);
    // The member who stayed keeps its subscription through the change.
    let live = receive(&mut carol_socket).await;
    assert_eq!(live[0], "EVENT", "{live}");
    assert_eq!(live[1], "q");
    assert_eq!(live[2]["id"], after.id.to_hex());

    let (mut again, challenge) = connect(&server.url).await;
    let refused = auth(&mut again, &server.url, &challenge, &alice).await;
    assert_eq!(refused[2], false, "a removed key is refused: {refused}");
    assert!(
        refused[3].as_str().unwrap().starts_with("restricted:"),
        "{refused}"
    );
    drop((again, bob_socket, carol_socket));
    server.stop().await;
}

#[tokio::test]
async fn a_reload_spares_a_socket_still_authenticating_and_drops_an_idle_removed_member() {
    let tmp = TempDir::new().unwrap();
    let (alice, bob) = (Keys::generate(), Keys::generate());
    let server = start(tmp.path(), &[&alice]).await;
    // Authenticated, with nothing open.
    let mut alice_socket = member(&server.url, &alice).await;
    // Connected before the reload, not yet authenticated.
    let (mut waiting, challenge) = connect(&server.url).await;

    server.reload(&[&bob]).await;
    let (frames, code) = until_closed(&mut alice_socket).await;
    assert!(frames.is_empty(), "nothing was open to close: {frames:?}");
    assert_eq!(code, Some(1008), "the connection goes all the same");

    // The waiting socket was left alone, and the challenge it was sent
    // before the reload lets the added key in.
    let ok = auth(&mut waiting, &server.url, &challenge, &bob).await;
    assert_eq!(ok[2], true, "{ok}");
    let stored = note(&bob, "on a socket opened before the reload");
    assert_eq!(publish(&mut waiting, &stored).await[2], true);
    drop(waiting);
    server.stop().await;
}

/// The built `wokd` binary serving the configuration at `path`, its log read
/// line by line. Killed if a test fails before stopping it.
#[cfg(unix)]
struct Daemon {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    log: Vec<String>,
    reader: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl Daemon {
    fn start(path: &Path) -> Self {
        use std::io::BufRead as _;
        use std::process::{Command, Stdio};
        let mut child = Command::new(env!("CARGO_BIN_EXE_wokd"))
            .arg("--config")
            .arg(path)
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let (line, lines) = std::sync::mpsc::channel();
        let stdout = child.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            for text in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                let _ = line.send(text);
            }
        });
        Self {
            child,
            lines,
            log: Vec::new(),
            reader: Some(reader),
        }
    }

    /// Send it `name`, such as `-HUP`.
    fn signal(&self, name: &str) {
        let sent = std::process::Command::new("kill")
            .args([name, &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success(), "kill {name}");
    }

    /// Read its log until a line contains `needle`, within ten seconds.
    fn wait_for(&mut self, needle: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let text = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no log line with {needle:?} in: {:#?}", self.log));
            let found = text.contains(needle);
            self.log.push(text);
            if found {
                return;
            }
        }
    }

    /// Stop it with SIGTERM, which it must still be running to take, and
    /// return its whole log once it has exited cleanly.
    fn stop(mut self) -> String {
        assert!(self.child.try_wait().unwrap().is_none(), "still running");
        self.signal("-TERM");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "wokd stops on SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "{status}");
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        self.log.extend(self.lines.try_iter());
        self.log.join("\n")
    }
}

#[cfg(unix)]
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `wokd probe`, a container's health check: it passes while the relay
/// listens, fails before and after, and never makes or locks the store.
#[cfg(unix)]
#[test]
fn the_probe_passes_only_while_the_relay_listens_and_leaves_the_store_alone() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let path = tmp.path().join("wokd.toml");
    let alice = Keys::generate();
    let port = free_port();
    let url = format!("ws://127.0.0.1:{port}{PATH}");
    // An unspecified address, as a container's relay has: the probe tries
    // loopback.
    let text = config_text(&data, &[&alice], &url, "");
    std::fs::write(&path, format!("listen = \"0.0.0.0:{port}\"\n{text}")).unwrap();
    let probe = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_wokd"))
            .arg("probe")
            .args(args)
            .output()
            .unwrap()
    };
    let config = path.to_str().unwrap();

    let before = probe(&["--config", config]);
    assert_eq!(before.status.code(), Some(1), "{before:?}");
    assert!(!data.exists(), "the probe made no data directory");

    let daemon = Daemon::start(&path);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { drop(member_once_listening(&url, &alice).await) });
    // The relay holds the data directory's lock all the while.
    let during = probe(&["--config", config]);
    assert!(during.status.success(), "{during:?}");
    daemon.stop();

    let after = probe(&["--config", config]);
    assert_eq!(after.status.code(), Some(1), "{after:?}");
    // A health check reserves 2, so a wrong command line or file is 1 too.
    for args in [
        &[][..],
        &["--config"],
        &["--config", "/nonexistent/wokd.toml"],
    ] {
        let wrong = probe(args);
        assert_eq!(wrong.status.code(), Some(1), "{args:?}: {wrong:?}");
    }
}

/// A port nothing listens on, for a configuration's `listen`.
#[cfg(unix)]
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Authenticate as `keys` once the binary at `url` listens.
#[cfg(unix)]
async fn member_once_listening(url: &str, keys: &Keys) -> Socket {
    let (mut socket, challenge) = connect_once_listening(url).await;
    assert_eq!(auth(&mut socket, url, &challenge, keys).await[2], true);
    socket
}

/// The binary itself: SIGHUP reloads the file, a bad file changes nothing,
/// SIGHUP does not stop it, and no key reaches its log.
#[cfg(unix)]
#[test]
fn sighup_reloads_the_members_and_a_bad_file_changes_nothing() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let path = tmp.path().join("wokd.toml");
    let (alice, bob) = (Keys::generate(), Keys::generate());
    let port = free_port();
    let url = format!("ws://127.0.0.1:{port}{PATH}");
    let write = |text: String| {
        std::fs::write(&path, format!("listen = \"127.0.0.1:{port}\"\n{text}")).unwrap();
    };
    write(config_text(&data, &[&alice], &url, ""));
    let mut daemon = Daemon::start(&path);

    let client = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let secret = alice.secret_key().to_bech32().unwrap();
    client.block_on(async {
        let mut alice_socket = member_once_listening(&url, &alice).await;
        assert!(
            query(&mut alice_socket, json!({"kinds": [1]}))
                .await
                .unwrap()
                .is_empty()
        );

        // A secret key pasted by mistake: refused, members unchanged.
        write(
            config_text(&data, &[&bob], &url, "")
                .replace(&bob.public_key().to_bech32().unwrap(), &secret),
        );
        daemon.signal("-HUP");
        daemon.wait_for("reload refused");
        send(&mut alice_socket, json!(["COUNT", "c", {"kinds": [1]}])).await;
        let counted = receive(&mut alice_socket).await;
        assert_eq!(counted[0], "COUNT", "still a member: {counted}");

        // Alice out, Bob in, and one setting only a restart applies.
        write(config_text(
            &data,
            &[&bob],
            &url,
            "relay_information = false",
        ));
        daemon.signal("-HUP");
        let (frames, code) = until_closed(&mut alice_socket).await;
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0][0], "CLOSED");
        assert_eq!(code, Some(1008));
        let mut bob_socket = member(&url, &bob).await;
        let stored = note(&bob, "after SIGHUP");
        assert_eq!(publish(&mut bob_socket, &stored).await[2], true);
    });
    daemon.wait_for("membership changed");
    daemon.wait_for("relay_information");

    // SIGHUP did not stop it; SIGTERM does, cleanly.
    let log = daemon.stop();
    for key in [
        secret,
        alice.public_key().to_bech32().unwrap(),
        bob.public_key().to_bech32().unwrap(),
        alice.public_key().to_hex(),
        bob.public_key().to_hex(),
    ] {
        assert!(!log.contains(&key), "a key in the log:\n{log}");
    }
}

/// The binary itself: an AUTH naming another relay URL is refused as any bad
/// AUTH is, and the log says so at once, in a count, repeating nothing the
/// client sent.
#[cfg(unix)]
#[test]
fn an_auth_naming_another_url_is_logged_at_once_without_what_it_named() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("wokd.toml");
    let alice = Keys::generate();
    let port = free_port();
    let url = format!("ws://127.0.0.1:{port}{PATH}");
    std::fs::write(
        &path,
        format!(
            "listen = \"127.0.0.1:{port}\"\n{}",
            config_text(&tmp.path().join("data"), &[&alice], &url, "")
        ),
    )
    .unwrap();
    let mut daemon = Daemon::start(&path);
    let client = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client.block_on(async {
        // Naming `url` raises nothing.
        let _member = member_once_listening(&url, &alice).await;
        let (mut stray, challenge) = connect(&url).await;
        let refused = auth(
            &mut stray,
            "wss://elsewhere.example/events",
            &challenge,
            &alice,
        )
        .await;
        assert_eq!(refused[2], false, "{refused}");
        assert_eq!(refused[3], WRONG_ADDRESS);
    });
    daemon.wait_for("AUTH named a relay URL other than `url`");
    let log = daemon.stop();
    assert!(log.contains("attempts=1"), "{log}");
    for sent in [
        "elsewhere.example".to_owned(),
        alice.public_key().to_bech32().unwrap(),
        alice.public_key().to_hex(),
    ] {
        assert!(!log.contains(&sent), "{sent} in the log:\n{log}");
    }
}

#[test]
fn shutdown_answers_and_closes_an_open_socket_before_run_returns() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("ws://127.0.0.1:{port}{PATH}");
    let text = format!(
        "listen = \"127.0.0.1:{port}\"\nurl = \"{url}\"\ndata_dir = '{}'\n\
         max_store_bytes = 67108864\nmin_free_bytes = 0\nmembers = [\"{}\"]\n",
        tmp.path().display(),
        alice.public_key().to_bech32().unwrap()
    );
    let config = Config::from_toml(&text).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let (_reload, reloads) = mpsc::channel(1);
    // The server gets a runtime of its own, dropped as soon as `run`
    // returns, as in `main`.
    let server = std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(wokd::run(config, reloads, async move {
                let _ = stopped.await;
            }))
    });
    let client = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client.block_on(async {
        let (mut socket, challenge) = connect_once_listening(&url).await;
        assert_eq!(auth(&mut socket, &url, &challenge, &alice).await[2], true);
        let event = note(&alice, "in flight at shutdown");
        send(&mut socket, json!(["EVENT", event])).await;
        stop.send(()).unwrap();
        let mut answered = None;
        let close = loop {
            match timeout(Duration::from_secs(10), socket.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    let frame: Value = serde_json::from_str(&text).unwrap();
                    if frame[0] == "OK" && frame[1] == event.id.to_hex() {
                        answered = Some(frame);
                    }
                }
                Ok(Some(Ok(Message::Close(frame)))) => {
                    break frame.map(|frame| u16::from(frame.code));
                }
                Ok(Some(Ok(_))) => {}
                other => panic!("the socket ended without a close frame: {other:?}"),
            }
        };
        eprintln!("in-flight write at shutdown answered: {answered:?}");
        // Either the write was read before the shutdown, and is stored and
        // answered with its own OK, or it was still unread, and the close
        // answers it as not stored. Never unanswered.
        let frame = answered.expect("the in-flight write is answered");
        assert!(
            frame[2] == true
                || frame[3]
                    .as_str()
                    .is_some_and(|reason| reason.starts_with("error: connection closing")),
            "{frame}"
        );
        assert_eq!(close, Some(1001), "a going-away close, not a reset");
    });
    server
        .join()
        .unwrap()
        .expect("run returns cleanly after a shutdown");
}

#[tokio::test]
async fn a_removal_is_refused_while_the_relay_serves_the_data_directory() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let mut socket = member(&server.url, &alice).await;
    let event = note(&alice, "stored");
    assert_eq!(publish(&mut socket, &event).await[2], true);
    let config = server.config.clone();
    let refused = wokd::remove(&config, &Target::Ids(vec![event.id]));
    assert!(matches!(refused, Err(RemoveError::Running)), "{refused:?}");
    drop(socket);
    server.stop().await;
    // Stopped, the same removal runs.
    let done = wokd::remove(&config, &Target::Ids(vec![event.id])).unwrap();
    assert_eq!(done.removed, vec![event.id]);
}

#[tokio::test]
async fn an_operator_removes_a_foreign_signed_event_and_it_cannot_come_back() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let carol = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let mut socket = member(&server.url, &alice).await;
    let reported = note(&carol, "reported by a member");
    let own = note(&alice, "the member's own");
    assert_eq!(publish(&mut socket, &reported).await[2], true);
    assert_eq!(publish(&mut socket, &own).await[2], true);
    drop(socket);
    let config = server.config.clone();
    server.stop().await;

    let unknown = note(&alice, "never stored").id;
    let done = wokd::remove(&config, &Target::Ids(vec![reported.id, unknown])).unwrap();
    assert_eq!(done.removed, vec![reported.id]);
    assert_eq!(
        done.not_found,
        vec![unknown],
        "an id that was not stored is reported"
    );
    assert!(done.erased);

    let server = start(tmp.path(), &[&alice]).await;
    let mut socket = member(&server.url, &alice).await;
    let left = query(&mut socket, json!({"kinds": [1]})).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["id"], own.id.to_hex());
    let again = publish(&mut socket, &reported).await;
    eprintln!("re-published after removal: {again}");
    assert_eq!(again[2], false, "a removed event is not stored again");
    drop(socket);
    server.stop().await;
}

#[tokio::test]
async fn an_operator_removes_everything_a_key_signed() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let carol = Keys::generate();
    let server = start(tmp.path(), &[&alice]).await;
    let mut socket = member(&server.url, &alice).await;
    for i in 0..3 {
        let event = note(&carol, &format!("from carol {i}"));
        assert_eq!(publish(&mut socket, &event).await[2], true);
    }
    let own = note(&alice, "kept");
    assert_eq!(publish(&mut socket, &own).await[2], true);
    drop(socket);
    let config = server.config.clone();
    server.stop().await;
    let done = wokd::remove(&config, &Target::Author(carol.public_key())).unwrap();
    assert_eq!(done.removed.len(), 3);
    assert!(done.not_found.is_empty());

    let server = start(tmp.path(), &[&alice]).await;
    let mut socket = member(&server.url, &alice).await;
    let left = query(&mut socket, json!({"kinds": [1]})).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["id"], own.id.to_hex());
    drop(socket);
    server.stop().await;
}

#[test]
fn a_removal_with_no_store_says_so_and_creates_nothing() {
    let tmp = TempDir::new().unwrap();
    let alice = Keys::generate();
    let dir = tmp.path().join("absent");
    let text = format!(
        "url = \"ws://127.0.0.1:7447/events\"\ndata_dir = '{}'\nmax_store_bytes = 67108864\n\
         min_free_bytes = 0\nmembers = [\"{}\"]\n",
        dir.display(),
        alice.public_key().to_bech32().unwrap()
    );
    let config = Config::from_toml(&text).unwrap();
    let missing = wokd::remove(&config, &Target::Author(alice.public_key()));
    assert!(matches!(missing, Err(RemoveError::NoStore)), "{missing:?}");
    assert!(!dir.exists());
}

#[tokio::test]
async fn the_relay_information_document_says_login_is_required_and_names_nobody() {
    let dir = TempDir::new().unwrap();
    let alice = Keys::generate();
    let running = start(dir.path(), &[&alice]).await;
    let (status, head, body) = http_get(&running.url, "application/nostr+json").await;
    assert_eq!(status, 200, "{head}");
    assert!(
        head.contains("content-type: application/nostr+json"),
        "{head}"
    );
    assert!(head.contains("access-control-allow-origin: *"), "{head}");
    let document: Value = serde_json::from_str(&body).unwrap();
    let mut keys = document.as_object().unwrap().keys().collect::<Vec<_>>();
    keys.sort();
    assert_eq!(keys, ["limitation", "supported_nips"]);
    assert_eq!(document["limitation"]["auth_required"], true);
    assert_eq!(document["limitation"]["restricted_writes"], true);
    assert!(!body.contains(&alice.public_key().to_hex()));
    assert!(!body.contains(&alice.public_key().to_bech32().unwrap()));
    assert!(!body.contains("127.0.0.1"));
    // Without the NIP-11 media type there is no document.
    let (status, head, body) = http_get(&running.url, "application/json").await;
    assert!(!(200..300).contains(&status), "{head}");
    assert!(!body.contains("supported_nips"));
    // And a socket still has to log in as a member.
    let mut socket = member(&running.url, &alice).await;
    let event = note(&alice, "after the document");
    assert_eq!(publish(&mut socket, &event).await[2], true);
    drop(socket);
    running.stop().await;
}

#[tokio::test]
async fn with_relay_information_off_the_relay_serves_no_document() {
    let dir = TempDir::new().unwrap();
    let alice = Keys::generate();
    let running = start_with(dir.path(), &[&alice], "relay_information = false\n").await;
    assert!(!running.config.relay_information);
    let (status, head, body) = http_get(&running.url, "application/nostr+json").await;
    assert!(!(200..300).contains(&status), "{head}");
    assert!(!head.contains("access-control-allow-origin"), "{head}");
    assert!(!body.contains("supported_nips"));
    running.stop().await;
}

#[allow(clippy::too_many_arguments)]
fn room_grant(
    keeper: &Keys,
    server: &str,
    room: &str,
    guest: &Keys,
    device: &Keys,
    created_at: u64,
    status: &str,
    expiration: u64,
) -> Event {
    room_grant_named(
        "ab12cd34ef56ab12cd34ef56ab12cd34",
        keeper,
        server,
        room,
        guest,
        device,
        created_at,
        status,
        expiration,
    )
}

/// [`room_grant`] under a grant id of the caller's, for a second grant.
#[allow(clippy::too_many_arguments)]
fn room_grant_named(
    grant: &str,
    keeper: &Keys,
    server: &str,
    room: &str,
    guest: &Keys,
    device: &Keys,
    created_at: u64,
    status: &str,
    expiration: u64,
) -> Event {
    EventBuilder::new(Kind::from(24242), "")
        .tags([
            Tag::parse(["t", "event-grant"]).unwrap(),
            Tag::parse(["server", server]).unwrap(),
            Tag::parse(["d", room]).unwrap(),
            Tag::parse(["p", &guest.public_key().to_hex()]).unwrap(),
            Tag::parse(["device", &device.public_key().to_hex()]).unwrap(),
            Tag::parse(["grant", grant]).unwrap(),
            Tag::parse(["read", "1460"]).unwrap(),
            Tag::parse(["read", "1462"]).unwrap(),
            Tag::parse(["read", "20461"]).unwrap(),
            Tag::parse(["write", "1460"]).unwrap(),
            Tag::parse(["write", "20461"]).unwrap(),
            Tag::parse(["expiration", &expiration.to_string()]).unwrap(),
            Tag::parse(["status", status]).unwrap(),
        ])
        .custom_created_at(created_at.into())
        .finalize(keeper)
        .unwrap()
}

fn room_note(device: &Keys, room: &str, text: &str) -> Event {
    EventBuilder::new(Kind::from(1460), text)
        .tags([Tag::parse(["d", room]).unwrap()])
        .finalize(device)
        .unwrap()
}

#[tokio::test]
async fn a_keeper_grants_one_room_to_a_guest_and_revokes_it_across_restarts() {
    let tmp = TempDir::new().unwrap();
    let keeper = Keys::generate();
    let guest = Keys::generate();
    let device = Keys::generate();
    let room = "11".repeat(32);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let server = start(tmp.path(), &[&keeper]).await;
    let active = room_grant(
        &keeper,
        &server.url,
        &room,
        &guest,
        &device,
        now,
        "active",
        now + 3600,
    );
    let mut keeper_socket = member(&server.url, &keeper).await;
    assert_eq!(publish(&mut keeper_socket, &active).await[2], true);
    assert_eq!(publish(&mut keeper_socket, &active).await[2], true);
    assert!(
        query(&mut keeper_socket, json!({"ids": [active.id]}))
            .await
            .unwrap()
            .is_empty(),
        "authority is installed, never stored as room content"
    );
    drop(keeper_socket);
    let url = server.url.clone();
    server.stop().await;

    let server = restart(tmp.path(), &[&keeper], &url).await;
    let mut guest_socket = member(&server.url, &guest).await;
    let note = room_note(&device, &room, "only this room");
    assert_eq!(publish(&mut guest_socket, &note).await[2], true);
    let read = query(&mut guest_socket, json!({"kinds": [1460], "#d": [room]}))
        .await
        .unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0]["id"], note.id.to_hex());
    let elsewhere = room_note(&device, &"22".repeat(32), "outside the grant");
    assert_eq!(publish(&mut guest_socket, &elsewhere).await[2], false);
    drop(guest_socket);

    let revoked = room_grant(
        &keeper,
        &server.url,
        &room,
        &guest,
        &device,
        now + 1,
        "revoked",
        now + 3600,
    );
    let mut keeper_socket = member(&server.url, &keeper).await;
    assert_eq!(publish(&mut keeper_socket, &revoked).await[2], true);
    drop(keeper_socket);
    server.stop().await;

    let server = restart(tmp.path(), &[&keeper], &url).await;
    let (mut socket, challenge) = connect(&server.url).await;
    let refused = auth(&mut socket, &server.url, &challenge, &guest).await;
    assert_eq!(
        refused[2], false,
        "the revoked grant stays revoked: {refused}"
    );
    server.stop().await;
}

/// A guest's right to read is checked against the grants again whenever
/// they change. Here they change while a burst is on its way to a guest:
/// another guest is granted another room in the middle of it. The guest's
/// verdict has to be refreshed, on the blocking pool, before its next event
/// goes out, and it still gets every event of its own room, once each and
/// in the order committed. In eight runs that logged it, the refresh came
/// once a run, at the first event of a batch of live events.
#[tokio::test]
async fn a_guest_reads_a_burst_live_while_the_grants_change() {
    // Under the door's frame budget for one connection, with the keeper's
    // AUTH and two grants beside it.
    const BURST: usize = 100;
    let tmp = TempDir::new().unwrap();
    let keeper = Keys::generate();
    let (guest, device) = (Keys::generate(), Keys::generate());
    let (other, other_device) = (Keys::generate(), Keys::generate());
    let (room, other_room) = ("11".repeat(32), "22".repeat(32));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let server = start(tmp.path(), &[&keeper]).await;
    let mut keeper_socket = member(&server.url, &keeper).await;
    let granted = room_grant(
        &keeper,
        &server.url,
        &room,
        &guest,
        &device,
        now,
        "active",
        now + 3600,
    );
    assert_eq!(publish(&mut keeper_socket, &granted).await[2], true);

    let mut guest_socket = member(&server.url, &guest).await;
    send(
        &mut guest_socket,
        json!(["REQ", "room", {"kinds": [1460], "#d": [room], "limit": 0}]),
    )
    .await;
    assert_eq!(receive(&mut guest_socket).await, json!(["EOSE", "room"]));

    let notes: Vec<Event> = (0..BURST)
        .map(|n| room_note(&keeper, &room, &format!("burst {n}")))
        .collect();
    let change = room_grant_named(
        "cd34ef56ab12cd34ef56ab12cd34ef56",
        &keeper,
        &server.url,
        &other_room,
        &other,
        &other_device,
        now,
        "active",
        now + 3600,
    );
    // All of it sent before any reply is read, the grant in the middle.
    for (n, note) in notes.iter().enumerate() {
        if n == BURST / 2 {
            send(&mut keeper_socket, json!(["EVENT", change])).await;
        }
        send(&mut keeper_socket, json!(["EVENT", note])).await;
    }

    let mut seen = Vec::with_capacity(BURST);
    while seen.len() < BURST {
        let frame = receive(&mut guest_socket).await;
        assert_eq!(frame[0], "EVENT", "{frame}");
        assert_eq!(frame[1], "room");
        seen.push(frame[2]["id"].as_str().unwrap().to_owned());
    }
    let sent: Vec<String> = notes.iter().map(|note| note.id.to_hex()).collect();
    assert_eq!(seen, sent);
    assert_eq!(
        next_within(&mut guest_socket, Duration::from_millis(200)).await,
        None,
        "nothing else: no second copy, and no word of the other grant"
    );
    for _ in 0..=BURST {
        let answer = receive(&mut keeper_socket).await;
        assert_eq!(answer[0], "OK", "{answer}");
        assert_eq!(answer[2], true, "{answer}");
    }
    server.stop().await;
}

#[cfg(unix)]
#[path = "support/tls_deploy.rs"]
mod tls_deploy;

#[path = "support/backup.rs"]
mod backup;

#[path = "support/commands.rs"]
mod commands;
