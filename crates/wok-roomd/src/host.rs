//! Loopback-only host for the keeper-controlled room relay: the WebSocket
//! listener clients reach through a TLS proxy, the private Unix socket the
//! supervisor drives it by, and the command line.
use crate::relay::{
    Access, DeviceGrant, Door, LEASE_SECONDS, Live, RoomError, RoomRelay, RoomSpec, Subscription,
};
use axum::{
    Router,
    extract::{
        ConnectInfo, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use nostr::event::Event;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch},
};
use wok_store::{PutOutcome, relay::MAX_RELAY_FRAME_BYTES};

mod metrics;
mod recovery;
const QUEUE_LIMIT: usize = 128;

const USAGE: &str = "usage:
  wok-roomd --data <dir> --control <socket> --url <wss://host/events>
            --max-bytes <bytes> --min-free-bytes <bytes>
            [--listen <127.0.0.1:3745>] [--max-rooms <32>]
            [--max-connections <128>] [--local-test]";

/// Connections at once when the operator names no number: four times the 32
/// there were, which one node's few people and their devices filled, since
/// every room a device has open is a connection of its own.
pub const DEFAULT_CONNECTIONS: usize = 128;
/// The most connections covered by the four-room delivery test. An idle
/// connection wakes on a grant change or deadline. Measure load on the node
/// before raising the default.
pub const MAX_CONNECTIONS: usize = 256;
/// How often a connection is pinged.
const PING_EVERY: Duration = Duration::from_secs(30);
/// How long a connection may send nothing at all, not even a pong, before it
/// is taken to have gone and is closed: three pings.
const SILENT_AFTER: Duration = Duration::from_secs(90);

/// The command line. Every limit on storage is the operator's to state, so
/// the two byte counts have no default.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    /// The private directory that holds the room stores.
    pub data: PathBuf,
    /// The Unix socket the supervisor writes to. Its parent must be private.
    pub control: PathBuf,
    /// The loopback address the WebSocket listener binds.
    pub listen: SocketAddr,
    /// The public `/events` address clients name in their AUTH.
    pub url: String,
    /// The most bytes all rooms together may store.
    pub max_bytes: u64,
    /// The free space intake leaves on the volume.
    pub min_free_bytes: u64,
    /// The most rooms open at once.
    pub max_rooms: usize,
    /// The most WebSocket connections at once, 1 to [`MAX_CONNECTIONS`], of
    /// which three quarters may be at the ask door.
    pub max_connections: usize,
    /// Allow a `ws://` URL, for a test on one machine.
    pub local_test: bool,
}

impl Args {
    /// Read the arguments after the program's name. A flag takes its value
    /// from the next argument or after `=`, and may be given once.
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self, String> {
        let mut values: HashMap<&'static str, OsString> = HashMap::new();
        let mut local_test = false;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let text = arg.to_string_lossy().into_owned();
            let (name, inline) = match text.split_once('=') {
                Some((name, value)) if arg.to_str().is_some() => (name, Some(value)),
                _ => (text.as_str(), None),
            };
            if name == "--local-test" {
                if inline.is_some() || local_test {
                    return Err("--local-test takes no value and is given once".into());
                }
                local_test = true;
                continue;
            }
            let Some(known) = [
                "--data",
                "--control",
                "--listen",
                "--url",
                "--max-bytes",
                "--min-free-bytes",
                "--max-rooms",
                "--max-connections",
            ]
            .into_iter()
            .find(|known| *known == name) else {
                return Err(format!("unexpected argument {name}"));
            };
            let value = match inline {
                Some(value) => OsString::from(value),
                None => args.next().ok_or(format!("{known} needs a value"))?,
            };
            if values.insert(known, value).is_some() {
                return Err(format!("{known} is given more than once"));
            }
        }
        let mut path = |name: &'static str| {
            values
                .remove(name)
                .map(PathBuf::from)
                .ok_or(format!("{name} is required"))
        };
        let data = path("--data")?;
        let control = path("--control")?;
        fn parsed<T: std::str::FromStr>(
            values: &mut HashMap<&'static str, OsString>,
            name: &'static str,
        ) -> Result<Option<T>, String> {
            values
                .remove(name)
                .map(|value| {
                    value
                        .to_str()
                        .and_then(|text| text.parse().ok())
                        .ok_or(format!("{name} has a value that cannot be read"))
                })
                .transpose()
        }
        let max_connections =
            parsed(&mut values, "--max-connections")?.unwrap_or(DEFAULT_CONNECTIONS);
        if !(1..=MAX_CONNECTIONS).contains(&max_connections) {
            return Err(format!("--max-connections must be 1 to {MAX_CONNECTIONS}"));
        }
        Ok(Self {
            data,
            control,
            listen: parsed(&mut values, "--listen")?
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 3745))),
            url: parsed(&mut values, "--url")?.ok_or("--url is required")?,
            max_bytes: parsed(&mut values, "--max-bytes")?.ok_or("--max-bytes is required")?,
            min_free_bytes: parsed(&mut values, "--min-free-bytes")?
                .ok_or("--min-free-bytes is required")?,
            max_rooms: parsed(&mut values, "--max-rooms")?.unwrap_or(32),
            max_connections,
            local_test,
        })
    }
}

/// Why the process did not start, or stopped.
#[derive(Debug, Error)]
pub enum HostError {
    #[error("{0}")]
    Refused(&'static str),
    #[error("the public URL cannot be read: {0}")]
    Url(#[from] url::ParseError),
    #[error("the room stores cannot be opened: {0}")]
    Stores(#[from] RoomError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("the listener stopped: {0}")]
    Listener(#[from] tokio::task::JoinError),
}

type Feed = broadcast::Sender<Arc<Live>>;
type FeedKey = (String, Door);

/// Connections keep their own feed alive. A quiet room never consumes a
/// busy neighbour's queue, and asks do not compete with room history.
#[derive(Default)]
struct Feeds(Mutex<HashMap<FeedKey, std::sync::Weak<Feed>>>);

impl Feeds {
    fn subscribe(&self, room: &str, door: Door) -> Arc<Feed> {
        let mut feeds = self.0.lock().unwrap_or_else(|e| e.into_inner());
        feeds.retain(|_, feed| feed.strong_count() != 0);
        let slot = feeds.entry((room.to_owned(), door)).or_default();
        if let Some(feed) = slot.upgrade() {
            return feed;
        }
        let feed = Arc::new(broadcast::channel(QUEUE_LIMIT).0);
        *slot = Arc::downgrade(&feed);
        feed
    }

    fn publish(&self, live: Live) {
        let feed = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(live.room.clone(), live.door))
            .and_then(std::sync::Weak::upgrade);
        if let Some(feed) = feed {
            let _ = feed.send(Arc::new(live));
        }
    }
}

#[derive(Clone)]
struct Host {
    relay: Arc<RwLock<RoomRelay>>,
    url: Arc<str>,
    live: Arc<Feeds>,
    changes: watch::Sender<u64>,
    stopping: watch::Sender<bool>,
    slots: Arc<Semaphore>,
    asks: Arc<Semaphore>,
    rates: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
    limits: Limits,
    refusals: Arc<Refusals>,
    metrics: Arc<metrics::Metrics>,
}

/// What the host allows at once, and how soon it lets a vanished connection
/// go.
#[derive(Clone, Copy, Debug)]
struct Limits {
    connections: usize,
    ping_every: Duration,
    silent_after: Duration,
}

impl Limits {
    fn new(connections: usize) -> Self {
        Self {
            connections,
            ping_every: PING_EVERY,
            silent_after: SILENT_AFTER,
        }
    }

    /// Three quarters of the connections may be at the ask door, as 24 of the
    /// 32 were: a choice that leaves members at least a quarter of them, 32 of
    /// 128, however many strangers knock at once.
    fn asks(&self) -> usize {
        (self.connections * 3 / 4).max(1)
    }
}

/// Cumulative connections turned away or closed. Counts only:
/// never a key, a room or an address.
#[derive(Default)]
struct Refusals {
    /// Every connection slot was in use.
    full: AtomicU64,
    /// Over 60 new connections a minute from one source address.
    fast: AtomicU64,
    /// The ask door was full.
    asks: AtomicU64,
    /// Sent nothing, not even a pong, for too long.
    silent: AtomicU64,
    reported: Mutex<[u64; 4]>,
}

impl Refusals {
    /// One line on what was counted since the last call, which starts the
    /// counts again, or nothing when nothing was.
    fn report(&self, connections: usize) -> Option<String> {
        let current = [&self.full, &self.fast, &self.asks, &self.silent];
        let mut reported = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        let [full, fast, asks, silent] = std::array::from_fn(|i| {
            let count = current[i].load(Ordering::Relaxed);
            count.wrapping_sub(std::mem::replace(&mut reported[i], count))
        });
        let mut parts = Vec::new();
        if full > 0 {
            parts.push(format!(
                "turned away {full} with all {connections} connections in use"
            ));
        }
        if fast > 0 {
            parts.push(format!(
                "turned away {fast} over the 60 new connections a minute one address may open"
            ));
        }
        if asks > 0 {
            parts.push(format!("turned away {asks} at a full ask door"));
        }
        if silent > 0 {
            parts.push(format!("closed {silent} that had gone silent"));
        }
        (!parts.is_empty()).then(|| format!("in the last minute: {}", parts.join("; ")))
    }
}

impl Host {
    /// `limits.connections` connections in all, of which at most three
    /// quarters may be on the ask door.
    fn new(relay: RoomRelay, url: Arc<str>, limits: Limits) -> Self {
        let (changes, _) = watch::channel(0);
        Self {
            relay: Arc::new(RwLock::new(relay)),
            url,
            live: Arc::default(),
            changes,
            stopping: watch::channel(false).0,
            slots: Arc::new(Semaphore::new(limits.connections)),
            asks: Arc::new(Semaphore::new(limits.asks())),
            rates: Arc::new(Mutex::new(HashMap::new())),
            limits,
            refusals: Arc::default(),
            metrics: Arc::default(),
        }
    }

    fn router(&self) -> Router {
        Router::new()
            .route("/events", get(upgrade))
            .with_state(self.clone())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Hold a shared grant snapshot for authentication, reads and member writes.
async fn work<T: Send + 'static>(
    host: &Host,
    f: impl FnOnce(&RoomRelay) -> Result<T, RoomError> + Send + 'static,
) -> Result<T, RoomError> {
    let relay = host.relay.clone();
    tokio::task::spawn_blocking(move || {
        let relay = relay.read().map_err(|_| RoomError::Unavailable)?;
        f(&relay)
    })
    .await
    .map_err(|_| RoomError::Unavailable)?
}

/// Snapshot changes, maintenance and the ask/closing protocols are exclusive.
async fn exclusive<T: Send + 'static>(
    host: &Host,
    f: impl FnOnce(&mut RoomRelay) -> Result<T, RoomError> + Send + 'static,
) -> Result<T, RoomError> {
    let relay = host.relay.clone();
    tokio::task::spawn_blocking(move || {
        let mut relay = relay.write().map_err(|_| RoomError::Unavailable)?;
        f(&mut relay)
    })
    .await
    .map_err(|_| RoomError::Unavailable)?
}

async fn send(socket: &mut WebSocket, value: Value) -> bool {
    send_text(socket, value.to_string()).await
}

async fn send_text(socket: &mut WebSocket, text: String) -> bool {
    tokio::time::timeout(
        Duration::from_secs(5),
        socket.send(Message::Text(text.into())),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

/// The most live events one connection takes from the queue in one go.
const LIVE_BATCH_EVENTS: usize = 64;
/// The most serialised event bytes it takes in one go, past which it stops;
/// one event larger than this still goes alone.
const LIVE_BATCH_BYTES: usize = 64 * 1024;
/// How long a connection writes event frames, live or history, on one
/// access check before it checks again; any change to the allowlist checks
/// again at once.
const RECHECK: Duration = Duration::from_millis(250);

/// The live event a connection woke for and whatever else has queued behind
/// it, up to the batch bounds, and whether the queue
/// lagged: dropped events this connection had not read. What was taken
/// before a lag is still sent.
fn live_batch(
    first: Result<Arc<Live>, broadcast::error::RecvError>,
    live: &mut broadcast::Receiver<Arc<Live>>,
) -> (Vec<Arc<Live>>, bool) {
    let mut batch = Vec::new();
    let mut bytes = 0;
    let mut next = first.map_err(|_| ());
    loop {
        match next {
            Ok(delivered) => {
                bytes += delivered.json.len();
                batch.push(delivered);
            }
            Err(()) => return (batch, true),
        }
        if batch.len() >= LIVE_BATCH_EVENTS || bytes >= LIVE_BATCH_BYTES {
            return (batch, false);
        }
        next = match live.try_recv() {
            Ok(delivered) => Ok(delivered),
            Err(broadcast::error::TryRecvError::Empty) => return (batch, false),
            Err(_) => Err(()),
        };
    }
}

/// `["EVENT",<id>,<event>]` from an event already serialised.
fn event_frame(subscription: &str, event: &str) -> String {
    let id = Value::from(subscription).to_string();
    let mut frame = String::with_capacity(event.len() + id.len() + 12);
    frame.push_str("[\"EVENT\",");
    frame.push_str(&id);
    frame.push(',');
    frame.push_str(event);
    frame.push(']');
    frame
}

/// The address a connection is counted against: the peer's, or behind a
/// loopback proxy the last `X-Forwarded-For` entry. An IPv6 source counts as
/// its /64.
fn source(headers: &HeaderMap, peer: IpAddr) -> IpAddr {
    let ip = if peer.is_loopback() {
        headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(peer)
    } else {
        peer
    };
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or_else(|| {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }),
        ip => ip,
    }
}

async fn upgrade(
    State(host): State<Host>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    if *host.stopping.borrow() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let ip = source(&headers, peer.ip());
    {
        let mut rates = host
            .rates
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        rates.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(60));
        // A full table makes room by forgetting its oldest source, so many
        // sources at once cannot shut out a new one for the whole minute.
        if rates.len() >= 2048 && !rates.contains_key(&ip) {
            let oldest = rates
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(ip, _)| *ip);
            if let Some(oldest) = oldest {
                rates.remove(&oldest);
            }
        }
        let entry = rates.entry(ip).or_insert((Instant::now(), 0));
        if entry.1 >= 60 {
            host.refusals.fast.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        entry.1 += 1;
    }
    let Ok(permit) = host.slots.clone().try_acquire_owned() else {
        host.refusals.full.fetch_add(1, Ordering::Relaxed);
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    Ok(ws
        .max_message_size(MAX_RELAY_FRAME_BYTES)
        .max_frame_size(MAX_RELAY_FRAME_BYTES)
        .on_upgrade(move |socket| session(host, socket, permit)))
}

async fn authorised(host: &Host, access: &Access) -> bool {
    // The common case only reads the in-memory membership snapshot. Never
    // wait for an exclusive control operation on the async worker.
    match host.relay.try_read() {
        Ok(relay) => return relay.still_authorised(access, now()),
        Err(std::sync::TryLockError::Poisoned(_)) => return false,
        Err(std::sync::TryLockError::WouldBlock) => {}
    }
    let access = access.clone();
    work(
        host,
        move |relay| Ok(relay.still_authorised(&access, now())),
    )
    .await
    .unwrap_or(false)
}

/// Whether a connection's access still holds before its next event frame.
/// It is checked again, under the lock, only when the allowlist has changed
/// or the last check is older than `RECHECK`, so a run of frames does not
/// queue behind every other connection's work once per frame. A change is
/// marked seen before the check, which reads the state the control socket
/// stored before it announced the change; every `sync`, a lease renewal
/// included, is one.
async fn still_holds(
    host: &Host,
    access: &Access,
    changed: &mut watch::Receiver<u64>,
    checked: &mut Instant,
) -> bool {
    if changed.has_changed().unwrap_or(true) || checked.elapsed() >= RECHECK {
        changed.borrow_and_update();
        if !authorised(host, access).await {
            return false;
        }
        *checked = Instant::now();
    }
    true
}

async fn deadline(host: &Host, access: &Access) -> Result<tokio::time::Instant, RoomError> {
    let who = access.clone();
    work(host, move |relay| relay.access_deadline(&who, now()))
        .await
        .map(Into::into)
}

/// Flush a ready burst without waiting for a second frame. A failed check
/// abandons the socket, including any frames still in the write buffer.
async fn deliver<'a>(
    host: &Host,
    access: &Access,
    socket: &mut WebSocket,
    changed: &watch::Receiver<u64>,
    frames: impl Iterator<Item = (&'a str, &'a str)> + Send,
) -> bool {
    use futures_util::SinkExt;
    let start = Instant::now();
    let mut seen = changed.clone();
    let mut checked = Instant::now();
    if !authorised(host, access).await {
        return false;
    }
    let flush = async {
        let mut bytes = 0;
        let mut count = 0;
        for (id, text) in frames {
            if !still_holds(host, access, &mut seen, &mut checked).await {
                return false;
            }
            let frame = event_frame(id, text);
            bytes += frame.len();
            count += 1;
            if socket.feed(Message::Text(frame.into())).await.is_err() {
                return false;
            }
            if bytes >= 16 * 1024 || count == LIVE_BATCH_EVENTS {
                if !still_holds(host, access, &mut seen, &mut checked).await
                    || socket.flush().await.is_err()
                {
                    return false;
                }
                host.metrics
                    .delivered
                    .fetch_add(count as u64, Ordering::Relaxed);
                bytes = 0;
                count = 0;
            }
        }
        if count > 0 {
            if !still_holds(host, access, &mut seen, &mut checked).await
                || socket.flush().await.is_err()
            {
                return false;
            }
            host.metrics
                .delivered
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        true
    };
    let sent = tokio::time::timeout(Duration::from_secs(5), flush)
        .await
        .unwrap_or(false);
    host.metrics.delivery.record(start);
    sent
}

/// One connection selects its room and door once at authentication.
async fn session(host: Host, mut socket: WebSocket, _permit: OwnedSemaphorePermit) {
    let mut stop = host.stopping.subscribe();
    if *stop.borrow() {
        return;
    }
    let mut random = [0; 32];
    if getrandom::fill(&mut random).is_err() {
        return;
    }
    let challenge = hex::encode(random);
    if !send(&mut socket, json!(["AUTH", challenge])).await {
        return;
    }
    let auth = tokio::select! {
        _=stop.changed()=>return,
        reply=tokio::time::timeout(Duration::from_secs(10), socket.recv())=>reply,
    };
    let auth = match auth {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<Value>(&text).ok(),
        _ => None,
    };
    let Some(auth) = auth.filter(|v| v.as_array().is_some_and(|a| a.len() == 2) && v[0] == "AUTH")
    else {
        host.metrics.auth.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let Ok(event) = serde_json::from_value::<Event>(auth[1].clone()) else {
        host.metrics.auth.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let id = event.id.to_hex();
    let url = host.url.clone();
    let access = match work(&host, move |relay| {
        relay.authenticate(&event, &challenge, &url, now())
    })
    .await
    {
        Ok(access) => access,
        Err(error) => {
            let _ = send(&mut socket, json!(["OK", id, false, error.to_string()])).await;
            host.metrics.auth.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let _ask_permit = if access.door() == Door::Ask {
        match host.asks.clone().try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                host.refusals.asks.fetch_add(1, Ordering::Relaxed);
                let _ = send(&mut socket, json!(["OK", id, false, "ask door is full"])).await;
                return;
            }
        }
    } else {
        None
    };
    if !send(&mut socket, json!(["OK", id, true, ""])).await {
        return;
    }
    let mut subscriptions: BTreeMap<String, Subscription> = BTreeMap::new();
    let feed = host.live.subscribe(access.room(), access.door());
    let mut live = feed.subscribe();
    let mut changed = host.changes.subscribe();
    let Ok(mut until) = deadline(&host, &access).await else {
        return;
    };
    let mut recovery = recovery::Recovery::default();
    let mut window = Instant::now();
    let mut frames = 0u32;
    // A connection is pinged, and one that sends nothing, not even a pong,
    // for `silent_after` has gone: a phone that changed network leaves one
    // behind, which would otherwise hold its slot until the proxy gave up.
    let mut ping = tokio::time::interval_at(
        tokio::time::Instant::now() + host.limits.ping_every,
        host.limits.ping_every,
    );
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut heard = Instant::now();
    loop {
        // In this order. An ended access is noticed before anything else.
        // What is queued live is sent before the next frame is read, so a
        // connection that publishes keeps up with the burst it adds to.
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            result = changed.changed() => {
                if result.is_err() {
                    break;
                }
                host.metrics.idle.fetch_add(1, Ordering::Relaxed);
                let Ok(next) = deadline(&host, &access).await else {
                    let _ = send(&mut socket, json!(["NOTICE", "access removed"])).await;
                    break;
                };
                until = next;
            }
            // Includes a lease expiring with no traffic or renewal.
            _ = tokio::time::sleep_until(until) => {
                host.metrics.idle.fetch_add(1, Ordering::Relaxed);
                let Ok(next) = deadline(&host, &access).await else {
                    let _ = send(&mut socket, json!(["NOTICE", "node access ended"])).await;
                    break;
                };
                until = next;
            }
            _ = ping.tick() => {
                if heard.elapsed() >= host.limits.silent_after {
                    host.refusals.silent.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                let sent = tokio::time::timeout(
                    Duration::from_secs(5),
                    socket.send(Message::Ping(Default::default())),
                );
                if !sent.await.is_ok_and(|sent| sent.is_ok()) {
                    return;
                }
            }
            received = live.recv() => {
                if received.is_ok() {
                    host.metrics
                        .peak_pending
                        .fetch_max(live.len() as u64 + 1, Ordering::Relaxed);
                }
                let (batch, lagged) = live_batch(received, &mut live);
                if !batch.is_empty() && !subscriptions.is_empty() {
                    let mut frames = Vec::new();
                    for event in &batch {
                        for (id, sub) in &subscriptions {
                            if sub.matches(&access, event) {
                                frames.push((id.as_str(), event.json.as_ref()));
                            }
                        }
                    }
                    if !frames.is_empty()
                        && !deliver(&host, &access, &mut socket, &changed, frames.into_iter()).await
                    {
                        return;
                    }
                }
                if lagged {
                    host.metrics.lagged.fetch_add(1, Ordering::Relaxed);
                    let notice = json!(["NOTICE", "live stream interrupted; reconnect"]);
                    let _ = send(&mut socket, notice).await;
                    break;
                }
            },
            incoming = socket.recv() => {
                let Some(Ok(message)) = incoming else {
                    break;
                };
                heard = Instant::now();
                // 120 frames a minute, whatever they are.
                if window.elapsed() >= Duration::from_secs(60) {
                    window = Instant::now();
                    frames = 0;
                    recovery.turns = 0;
                }
                frames += 1;
                if frames > 120 {
                    host.metrics.rate.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                let Message::Text(text) = message else {
                    if matches!(message, Message::Close(_)) {
                        break;
                    }
                    continue;
                };
                if !authorised(&host, &access).await {
                    let _ = send(&mut socket, json!(["NOTICE", "access removed"])).await;
                    break;
                }
                let Ok(value) = serde_json::from_str::<Value>(&text) else {
                    break;
                };
                let Some(array) = value.as_array() else {
                    break;
                };
                match array.first().and_then(Value::as_str) {
                    Some("EVENT") if array.len() == 2 => {
                        host.metrics.received.fetch_add(1, Ordering::Relaxed);
                        let started = Instant::now();
                        let Ok(event) = serde_json::from_value::<Event>(array[1].clone()) else {
                            host.metrics.refused.fetch_add(1, Ordering::Relaxed);
                            break;
                        };
                        let id = event.id.to_hex();
                        let access = access.clone();
                        let feeds = host.live.clone();
                        let written = if access.door() == Door::Room {
                            work(&host, move |relay| {
                                relay.publish_member(&access, &event, now, |live| feeds.publish(live))
                            })
                            .await
                        } else {
                            exclusive(&host, move |relay| {
                                let (outcome, live) = relay.publish(&access, &event, now())?;
                                if outcome != PutOutcome::Duplicate {
                                    feeds.publish(live);
                                }
                                Ok(outcome)
                            })
                            .await
                        };
                        match written {
                            Ok(outcome) => {
                                host.metrics.accepted(outcome);
                                host.metrics.record(started);
                                if !send(&mut socket, json!(["OK", id, true, ""])).await {
                                    break;
                                }
                            }
                            Err(error) => {
                                host.metrics.refused.fetch_add(1, Ordering::Relaxed);
                                let refusal = json!(["OK", id, false, error.to_string()]);
                                if !send(&mut socket, refusal).await {
                                    break;
                                }
                            }
                        }
                    }
                    Some("REQ") if (3..=10).contains(&array.len()) => {
                        let Some(id) = array[1]
                            .as_str()
                            .filter(|id| !id.is_empty() && id.len() <= 64)
                            .map(str::to_owned)
                        else {
                            break;
                        };
                        // CLOSED must end the previous subscription too.
                        subscriptions.remove(&id);
                        recovery.close(&id);
                        if subscriptions.len() >= 16 {
                            host.metrics.subscriptions.fetch_add(1, Ordering::Relaxed);
                            let refusal = json!(["CLOSED", id, "too many subscriptions"]);
                            let _ = send(&mut socket, refusal).await;
                            continue;
                        }
                        let filters = array[2..].to_vec();
                        let who = access.clone();
                        let started = Instant::now();
                        let history =
                            work(&host, move |relay| relay.subscribe(&who, filters, now())).await;
                        host.metrics.query.record(started);
                        match history {
                            Ok((subscription, events)) => {
                                subscriptions.insert(id.clone(), subscription);
                                let frames = events.iter().map(|text| (id.as_str(), text.as_str()));
                                if !deliver(&host, &access, &mut socket, &changed, frames).await {
                                    return;
                                }
                                if !send(&mut socket, json!(["EOSE", id])).await {
                                    break;
                                }
                            }
                            Err(error) => {
                                host.metrics.subscriptions.fetch_add(1, Ordering::Relaxed);
                                let refusal = json!(["CLOSED", id, error.to_string()]);
                                if !send(&mut socket, refusal).await {
                                    break;
                                }
                            }
                        }
                    }
                    Some("PAGE" | "NEXT" | "NEG-OPEN" | "NEG-MSG" | "NEG-CLOSE") => {
                        let Some(id) = array
                            .get(1)
                            .and_then(Value::as_str)
                            .filter(|id| !id.is_empty() && id.len() <= 64)
                        else {
                            break;
                        };
                        let started = Instant::now();
                        let reply = match array[0].as_str() {
                            Some("NEG-CLOSE") => {
                                recovery.close_round(id);
                                continue;
                            }
                            Some("NEG-OPEN" | "NEG-MSG") => {
                                let result = recovery.negotiate(&host, &access, id, array).await;
                                host.metrics.query.record(started);
                                if !authorised(&host, &access).await {
                                    break;
                                }
                                match result {
                                    Ok(body) => json!(["NEG-MSG", id, body]),
                                    Err(reason) => json!(["NEG-ERR", id, reason]),
                                }
                            }
                            _ if subscriptions.contains_key(id) => {
                                json!(["NOTICE", "page needs a separate id"])
                            }
                            _ => {
                                let page = recovery.page(&host, &access, id, array).await;
                                host.metrics.query.record(started);
                                match page {
                                    Ok((events, more)) => {
                                        let frames = events.iter().map(|text| (id, text.as_str()));
                                        if !deliver(&host, &access, &mut socket, &changed, frames).await
                                        {
                                            return;
                                        }
                                        json!(["END", id, more])
                                    }
                                    Err(error) => json!(["CLOSED", id, error.to_string()]),
                                }
                            }
                        };
                        if !send(&mut socket, reply).await {
                            break;
                        }
                    }
                    Some("CLOSE") if array.len() == 2 => {
                        if let Some(id) = array[1].as_str() {
                            subscriptions.remove(id);
                            recovery.close(id);
                        }
                    }
                    _ => {
                        if !send(&mut socket, json!(["NOTICE", "unsupported request"])).await {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.send(Message::Close(None))).await;
}

/// One request on the control socket. `v` is the protocol version, 1.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
enum Control {
    Sync {
        v: u8,
        rooms: Vec<RoomSpec>,
        grants: Vec<DeviceGrant>,
    },
    Purge {
        v: u8,
        room: String,
    },
    Publish {
        v: u8,
        room: String,
        events: Vec<Event>,
    },
    Status {
        v: u8,
    },
}

/// One control connection: a JSON request of at most 1 MiB, read to the end
/// of the stream within five seconds, and one JSON reply.
async fn control(mut stream: UnixStream, host: Host) {
    let mut stop = host.stopping.subscribe();
    if *stop.borrow() {
        return;
    }
    let mut bytes = Vec::new();
    let mut input = (&mut stream).take(1024 * 1024 + 1);
    let read = tokio::select! {
        biased;
        _=stop.changed()=>return,
        result=tokio::time::timeout(
        Duration::from_secs(5),
        input.read_to_end(&mut bytes))=>result,
    };
    let request = match read {
        Ok(Ok(n)) if n <= 1024 * 1024 => serde_json::from_slice::<Control>(&bytes).ok(),
        _ => None,
    };
    let sync = matches!(request, Some(Control::Sync { .. }));
    let changed = matches!(request, Some(Control::Sync { .. } | Control::Purge { .. }));
    let result = match request {
        Some(Control::Sync {
            v: 1,
            rooms,
            grants,
        }) => {
            exclusive(&host, move |relay| {
                relay.synchronise(rooms, grants, now())?;
                Ok(json!({"leaseSeconds":LEASE_SECONDS}))
            })
            .await
        }
        Some(Control::Purge { v: 1, room }) => {
            exclusive(&host, move |relay| {
                Ok(json!({"eventsDeleted":relay.purge(&room,now())?}))
            })
            .await
        }
        Some(Control::Status { v: 1 }) => {
            let snapshot = host.clone();
            work(&host, move |relay| snapshot.status(relay)).await
        }
        Some(Control::Publish { v: 1, room, events })
            if !events.is_empty() && events.len() <= 2 =>
        {
            let feeds = host.live.clone();
            let metrics = host.metrics.clone();
            let started = Instant::now();
            let count = events.len() as u64;
            metrics.received.fetch_add(count, Ordering::Relaxed);
            exclusive(&host, move |relay| {
                let committed = relay
                    .publish_closing_events(&room, &events, now())
                    .inspect_err(|_| {
                        metrics.refused.fetch_add(count, Ordering::Relaxed);
                    })?;
                metrics.record(started);
                let mut accepted = Vec::with_capacity(committed.len());
                for (outcome, live) in committed {
                    metrics.accepted(outcome);
                    accepted.push(live.event.id.to_hex());
                    if outcome != PutOutcome::Duplicate {
                        feeds.publish(live);
                    }
                }
                Ok(json!({"accepted":accepted}))
            })
            .await
        }
        _ => Err(RoomError::Invalid),
    };
    if sync {
        let counter = if result.is_ok() {
            &host.metrics.renewals
        } else {
            &host.metrics.rejected_syncs
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
    if changed {
        host.changes
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }
    let value = match result {
        Ok(value) => json!({"v":1,"ok":true,"result":value}),
        Err(error) => json!({"v":1,"ok":false,"error":error.to_string()}),
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(value.to_string().as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

/// Take one room turn at a time, so a lease renewal or a signal does
/// not have to wait for the whole maintenance pass.
async fn maintain(host: Host) {
    let mut report_at = Instant::now();
    loop {
        let started = Instant::now();
        let more = exclusive(&host, |relay| relay.expire_slice(now())).await;
        host.metrics.expiry.record(started);
        if Instant::now() >= report_at {
            report_at = Instant::now() + Duration::from_secs(60);
            if let Some(report) = host.refusals.report(host.limits.connections) {
                use std::io::Write as _;
                let _ = writeln!(std::io::stderr(), "wok-roomd: {report}");
            }
        }
        let pause = match more {
            Ok(true) => Duration::from_millis(10),
            Ok(false) => Duration::from_secs(60),
            Err(_) => Duration::from_secs(1),
        };
        tokio::time::sleep(pause).await;
    }
}

/// Serve until SIGINT or SIGTERM. While it runs it writes at most one line a
/// minute to standard error, and only when connections were turned away or
/// closed for going silent: counts, never a key, a room or an address.
pub async fn run(args: Args) -> Result<(), HostError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let url = url::Url::parse(&args.url)?;
    if !args.listen.ip().is_loopback()
        || (!args.local_test && url.scheme() != "wss")
        || (args.local_test && !matches!(url.scheme(), "ws" | "wss"))
        || url.path() != "/events"
        || url.host_str().is_none()
        || url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(HostError::Refused(
            "room relay needs a loopback listener and an explicit /events WebSocket URL",
        ));
    }
    let core = RoomRelay::open(
        &args.data,
        args.max_bytes,
        args.min_free_bytes,
        args.max_rooms,
    )?;
    let parent = args
        .control
        .parent()
        .ok_or(HostError::Refused("control socket needs a private parent"))?;
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(HostError::Refused(
            "control socket parent must be a private directory",
        ));
    }
    if let Ok(metadata) = std::fs::symlink_metadata(&args.control) {
        if !metadata.file_type().is_socket() {
            return Err(HostError::Refused("control path is not a socket"));
        }
        // A socket nothing answers is what a killed process left behind.
        match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(&args.control)).await
        {
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                std::fs::remove_file(&args.control)?
            }
            _ => return Err(HostError::Refused("control socket is already in use")),
        }
    }
    let listener = TcpListener::bind(args.listen).await?;
    let control_listener = UnixListener::bind(&args.control)?;
    std::fs::set_permissions(&args.control, std::fs::Permissions::from_mode(0o600))?;
    let host = Host::new(core, args.url.into(), Limits::new(args.max_connections));
    let local = host.clone();
    let controls = Arc::new(Semaphore::new(8));
    let drains = controls.clone();
    let control_task = tokio::spawn(async move {
        while let Ok((stream, _)) = control_listener.accept().await {
            let Ok(permit) = controls.clone().try_acquire_owned() else {
                continue;
            };
            let host = local.clone();
            tokio::spawn(async move {
                let _permit = permit;
                control(stream, host).await;
            });
        }
    });
    let router = host.router();
    let mut server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    let maintenance = tokio::spawn(maintain(host.clone()));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = tokio::select! {
        received = tokio::signal::ctrl_c() => received.map_err(HostError::from),
        _ = term.recv() => Ok(()),
        result = &mut server => result.map_err(HostError::from).and_then(|result| result.map_err(HostError::from)),
    };
    maintenance.abort();
    host.stopping.send_replace(true);
    control_task.abort();
    server.abort();
    let _ = control_task.await;
    // Upgraded sockets outlive the HTTP listener. Each holds its permit
    // through the last accepted commit and its acknowledgement.
    let _ = tokio::time::timeout(Duration::from_secs(6), async {
        let _sessions = host
            .slots
            .clone()
            .acquire_many_owned(host.limits.connections as u32)
            .await;
        let _controls = drains.acquire_many_owned(8).await;
    })
    .await;
    std::fs::remove_file(args.control)?;
    result
}

/// The `wok-roomd` command line: 0 once stopped by a signal, 2 for a usage
/// mistake, 1 for anything else that kept it from running.
pub fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args
        .iter()
        .any(|arg| matches!(arg.to_str(), Some("--help" | "-h")))
    {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match Args::parse(args) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("wok-roomd: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(12)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("wok-roomd: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(args));
    runtime.shutdown_timeout(Duration::from_secs(2));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("wok-roomd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    mod delivery;
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use nostr::{
        event::{EventBuilder, FinalizeEvent, Kind, Tag},
        key::Keys,
        types::Timestamp,
    };
    use std::collections::HashSet;
    use tempfile::TempDir;
    use tokio_tungstenite::{connect_async, tungstenite::Message as ClientMessage};
    type Client = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    fn arguments(list: &[&str]) -> Result<Args, String> {
        Args::parse(list.iter().map(OsString::from))
    }

    /// The flags a supervisor passes, each with its value as the next
    /// argument. Their names and meanings are a contract with it.
    #[test]
    fn a_supervisors_argument_list_is_read_as_given() {
        let args = arguments(&[
            "--data",
            "/var/lib/node/rooms",
            "--control",
            "/var/lib/node/relay.sock",
            "--listen",
            "127.0.0.1:4001",
            "--url",
            "wss://node.example/events",
            "--max-bytes",
            "1073741824",
            "--min-free-bytes",
            "268435456",
            "--max-rooms",
            "16",
            "--max-connections",
            "64",
        ])
        .unwrap();
        assert_eq!(
            args,
            Args {
                data: "/var/lib/node/rooms".into(),
                control: "/var/lib/node/relay.sock".into(),
                listen: "127.0.0.1:4001".parse().unwrap(),
                url: "wss://node.example/events".into(),
                max_bytes: 1_073_741_824,
                min_free_bytes: 268_435_456,
                max_rooms: 16,
                max_connections: 64,
                local_test: false,
            }
        );
    }

    #[test]
    fn the_listener_room_and_connection_counts_have_defaults_and_the_byte_limits_do_not() {
        let required = [
            "--data=rooms",
            "--control=private/relay.sock",
            "--url=ws://127.0.0.1:3745/events",
            "--max-bytes=1000",
            "--min-free-bytes=0",
        ];
        let args = arguments(&[&required[..], &["--local-test"][..]].concat()).unwrap();
        assert_eq!(args.listen, "127.0.0.1:3745".parse().unwrap());
        assert_eq!(args.max_rooms, 32);
        assert_eq!(args.max_connections, DEFAULT_CONNECTIONS);
        assert!(args.local_test);
        for missing in 0..required.len() {
            let mut list = required.to_vec();
            list.remove(missing);
            assert!(arguments(&list).is_err(), "without {}", required[missing]);
        }
    }

    #[test]
    fn a_mistyped_repeated_or_valueless_flag_is_refused() {
        let base = [
            "--data",
            "rooms",
            "--control",
            "relay.sock",
            "--url",
            "wss://node.example/events",
            "--max-bytes",
            "1000",
            "--min-free-bytes",
            "0",
        ];
        assert!(arguments(&base).is_ok());
        for extra in [
            &["--max-room", "4"][..],
            &["room-relay"],
            &["--data", "elsewhere"],
            &["--max-rooms"],
            &["--max-rooms", "many"],
            &["--max-connections"],
            &["--max-connections", "0"],
            &["--max-connections", "257"],
            &["--max-bytes", "-1"],
            &["--listen", "localhost"],
            &["--local-test=true"],
            &["--local-test", "--local-test"],
        ] {
            let list = [&base[..], extra].concat();
            assert!(arguments(&list).is_err(), "{extra:?}");
        }
    }

    struct Fixture {
        host: Host,
        address: SocketAddr,
        socket: PathBuf,
        server: tokio::task::JoinHandle<()>,
        control: tokio::task::JoinHandle<()>,
        _temp: TempDir,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
            self.control.abort();
        }
    }
    async fn fixture() -> Fixture {
        fixture_holding(1_000_000).await
    }
    async fn fixture_holding(max_bytes: u64) -> Fixture {
        fixture_on(max_bytes, Limits::new(DEFAULT_CONNECTIONS)).await
    }
    async fn fixture_on(max_bytes: u64, limits: Limits) -> Fixture {
        let temp = TempDir::new().unwrap();
        let relay = RoomRelay::open(temp.path(), max_bytes, 0, 4).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let host = Host::new(relay, format!("ws://{address}/events").into(), limits);
        let router = host.router();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let socket = temp.path().join("control.sock");
        let local = UnixListener::bind(&socket).unwrap();
        let control_host = host.clone();
        let control = tokio::spawn(async move {
            while let Ok((stream, _)) = local.accept().await {
                control(stream, control_host.clone()).await;
            }
        });
        Fixture {
            host,
            address,
            socket,
            server,
            control,
            _temp: temp,
        }
    }
    async fn command(f: &Fixture, value: Value) -> Value {
        command_at(&f.socket, value).await
    }
    async fn command_at(socket: &std::path::Path, value: Value) -> Value {
        let mut stream = UnixStream::connect(socket).await.unwrap();
        stream
            .write_all(value.to_string().as_bytes())
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
    fn signed(keys: &Keys, kind: u16, content: &str, tags: Vec<Vec<String>>) -> Event {
        EventBuilder::new(Kind::from(kind), content)
            .custom_created_at(Timestamp::from_secs(now()))
            .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
            .finalize(keys)
            .unwrap()
    }
    async fn receive(client: &mut Client) -> Value {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(3), client.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            // The client library answers the relay's pings itself.
            if !message.is_ping() && !message.is_pong() {
                return serde_json::from_str(message.to_text().unwrap()).unwrap();
            }
        }
    }
    async fn login(f: &Fixture, room: &str, keys: &Keys, mode: &str) -> (Client, bool) {
        login_from(f, room, keys, mode, None).await
    }
    /// `from` stands in for the address a proxy would name, so that a test
    /// with many connections is not held to one address's 60 a minute.
    async fn login_from(
        f: &Fixture,
        room: &str,
        keys: &Keys,
        mode: &str,
        from: Option<&str>,
    ) -> (Client, bool) {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut request = format!("ws://{}/events", f.address)
            .into_client_request()
            .unwrap();
        if let Some(from) = from {
            request
                .headers_mut()
                .insert("x-forwarded-for", from.parse().unwrap());
        }
        let (mut client, _) = connect_async(request).await.unwrap();
        let challenge = receive(&mut client).await;
        let event = signed(
            keys,
            22242,
            "",
            vec![
                vec!["challenge".into(), challenge[1].as_str().unwrap().into()],
                vec!["relay".into(), f.host.url.to_string()],
                vec!["room".into(), room.into()],
                vec!["mode".into(), mode.into()],
            ],
        );
        client
            .send(ClientMessage::Text(
                json!(["AUTH", event]).to_string().into(),
            ))
            .await
            .unwrap();
        let response = receive(&mut client).await;
        (client, response[2] == true)
    }
    #[tokio::test]
    async fn websocket_history_and_revocation_follow_the_local_control_snapshot() {
        let f = fixture().await;
        let room = "01".repeat(32);
        let inviter = Keys::generate();
        let device = Keys::generate();
        let rooms = json!([{"room":room,"inviter":inviter.public_key().to_hex(),"ends":null}]);
        let grants = json!([{"room":room,"device":device.public_key().to_hex(),"expires":now()+3600,"read":true,"write":true}]);
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})).await["ok"],
            true
        );
        let (mut client, allowed) = login(&f, &room, &device, "room").await;
        assert!(allowed);
        let (_, allowed) = login(&f, &room, &Keys::generate(), "room").await;
        assert!(!allowed);
        let event = signed(
            &Keys::generate(),
            1464,
            "sealed fixture",
            vec![vec!["expiration".into(), (now() + 600).to_string()]],
        );
        client
            .send(ClientMessage::Text(
                json!(["EVENT", event]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(receive(&mut client).await[2], true);
        client
            .send(ClientMessage::Text(
                json!(["REQ", "history", {}]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(receive(&mut client).await[2]["id"], event.id.to_hex());
        assert_eq!(receive(&mut client).await[0], "EOSE");
        let (mut ask, allowed) = login(&f, &room, &Keys::generate(), "ask").await;
        assert!(allowed);
        for (request, denied) in [
            (json!(["PAGE", "p", {}]), "CLOSED"),
            (json!(["NEG-OPEN", "n", {}, "61"]), "NEG-ERR"),
        ] {
            ask.send(ClientMessage::Text(request.to_string().into()))
                .await
                .unwrap();
            let answer = receive(&mut ask).await;
            assert_eq!(answer[0], denied);
            assert!(!answer.to_string().contains(&event.id.to_hex()));
        }
        drop(ask);
        let closing = vec![
            signed(
                &inviter,
                1462,
                "sealed close",
                vec![vec!["expiration".into(), (now() + 600).to_string()]],
            ),
            signed(
                &inviter,
                1461,
                r#"{"v":1,"ended":true}"#,
                vec![vec!["expiration".into(), (now() + 600).to_string()]],
            ),
        ];
        assert_eq!(
            command(
                &f,
                json!({"op":"publish","v":1,"room":room,"events":closing})
            )
            .await["ok"],
            true
        );
        for event in &closing {
            assert_eq!(receive(&mut client).await[2]["id"], event.id.to_hex());
        }
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":[]})).await["ok"],
            true
        );
        assert_eq!(receive(&mut client).await[0], "NOTICE");
        assert_eq!(
            command(&f, json!({"op":"purge","v":1,"room":room})).await["result"]["eventsDeleted"],
            3
        );
        let (_, allowed) = login(&f, &room, &device, "room").await;
        assert!(!allowed);
        let status = command(&f, json!({"op":"status","v":1})).await;
        assert_eq!(status["result"]["usedBytes"], 0);
    }

    /// A live event published after a `sync` that removes a device's grant
    /// has returned never reaches that device's open connection: it is told
    /// and closed. (The change notice usually closes it before the event
    /// arrives; `delivers` refusing the event is tested in `relay`.)
    #[tokio::test]
    async fn an_event_after_a_removing_sync_never_reaches_the_removed_device() {
        let f = fixture().await;
        let room = "03".repeat(32);
        let inviter = Keys::generate();
        let removed = Keys::generate();
        let kept = Keys::generate();
        let grant = |keys: &Keys| json!({"room":room,"device":keys.public_key().to_hex(),"expires":now()+3600,"read":true,"write":true});
        let rooms = json!([{"room":room,"inviter":inviter.public_key().to_hex(),"ends":null}]);
        let both = json!([grant(&removed), grant(&kept)]);
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":both})).await["ok"],
            true
        );
        let mut clients = Vec::new();
        for keys in [&removed, &kept] {
            let (mut client, allowed) = login(&f, &room, keys, "room").await;
            assert!(allowed);
            client
                .send(ClientMessage::Text(
                    json!(["REQ", "live", {}]).to_string().into(),
                ))
                .await
                .unwrap();
            assert_eq!(receive(&mut client).await[0], "EOSE");
            clients.push(client);
        }
        let mut kept_client = clients.pop().unwrap();
        let mut removed_client = clients.pop().unwrap();
        let only_kept = json!([grant(&kept)]);
        assert_eq!(
            command(
                &f,
                json!({"op":"sync","v":1,"rooms":rooms,"grants":only_kept})
            )
            .await["ok"],
            true
        );
        let late: Vec<Event> = (0..3)
            .map(|i| {
                signed(
                    &kept,
                    1464,
                    &format!("late {i}"),
                    vec![vec!["expiration".into(), (now() + 600).to_string()]],
                )
            })
            .collect();
        for event in &late {
            kept_client
                .send(ClientMessage::Text(
                    json!(["EVENT", event]).to_string().into(),
                ))
                .await
                .unwrap();
        }
        let mut seen = 0;
        while seen < late.len() * 2 {
            let message = receive(&mut kept_client).await;
            assert!(message[0] == "OK" || message[0] == "EVENT", "{message}");
            seen += 1;
        }
        let first = receive(&mut removed_client).await;
        assert_eq!(first[0], "NOTICE", "{first}");
        while let Ok(Some(Ok(message))) =
            tokio::time::timeout(Duration::from_secs(3), removed_client.next()).await
        {
            assert!(!message.is_text(), "{message:?}");
        }
    }

    /// Every frame a connection reads until it has `events` live events
    /// and `oks` OKs, or the first frame that is neither.
    /// The connection limit is the operator's. At it, the next connection is
    /// refused before any AUTH and counted without its address, and the slot
    /// comes back when a connection goes.
    #[tokio::test]
    async fn a_full_relay_refuses_the_next_connection_and_counts_it() {
        let f = fixture_on(1_000_000, Limits::new(2)).await;
        let url = format!("ws://{}/events", f.address);
        let (mut first, _) = connect_async(url.as_str()).await.unwrap();
        let (mut second, _) = connect_async(url.as_str()).await.unwrap();
        assert_eq!(receive(&mut first).await[0], "AUTH");
        assert_eq!(receive(&mut second).await[0], "AUTH");
        match connect_async(url.as_str()).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE)
            }
            other => panic!("a third connection was not refused: {other:?}"),
        }
        assert_eq!(
            f.host.refusals.report(2).as_deref(),
            Some("in the last minute: turned away 1 with all 2 connections in use")
        );
        assert_eq!(f.host.refusals.report(2), None);
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(3);
        while let Err(error) = connect_async(url.as_str()).await {
            assert!(
                Instant::now() < deadline,
                "the slot did not come back: {error:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(second);
    }

    /// A connection is pinged. One that answers stays open however quiet its
    /// room; one that stops answering, as a phone that changed network
    /// leaves its old ones, is closed and counted, and its slot is free.
    #[tokio::test]
    async fn a_connection_that_stops_answering_pings_is_closed_and_frees_its_slot() {
        let limits = Limits {
            connections: 1,
            ping_every: Duration::from_millis(100),
            silent_after: Duration::from_millis(400),
        };
        let f = fixture_on(1_000_000, limits).await;
        let room = "03".repeat(32);
        let inviter = Keys::generate();
        let device = Keys::generate();
        let rooms = json!([{"room":room,"inviter":inviter.public_key().to_hex(),"ends":null}]);
        let grants = json!([{"room":room,"device":device.public_key().to_hex(),"expires":now()+3600,"read":true,"write":true}]);
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})).await["ok"],
            true
        );
        let (mut client, allowed) = login(&f, &room, &device, "room").await;
        assert!(allowed);
        // Reading answers every ping, so a second and a half, more than three
        // silent spells, passes with the connection open and nothing but pings.
        let until = tokio::time::Instant::now() + Duration::from_millis(1500);
        let mut pings = 0;
        while let Ok(message) = tokio::time::timeout_at(until, client.next()).await {
            let message = message.expect("the connection stays open").unwrap();
            assert!(message.is_ping(), "{message:?}");
            pings += 1;
        }
        assert!(pings >= 5, "{pings} pings");
        assert_eq!(f.host.refusals.report(1), None);
        // Not reading leaves the pings unanswered.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(
            f.host.refusals.report(1).as_deref(),
            Some("in the last minute: closed 1 that had gone silent")
        );
        let (_again, allowed) = login(&f, &room, &device, "room").await;
        assert!(allowed, "the slot was not freed");
    }

    async fn read_burst(
        client: &mut futures_util::stream::SplitStream<Client>,
        events: usize,
        oks: usize,
    ) -> Result<Vec<String>, String> {
        let mut ids = Vec::new();
        let mut answered = 0;
        while ids.len() < events || answered < oks {
            let message = match tokio::time::timeout(Duration::from_secs(5), client.next()).await {
                Ok(Some(Ok(message))) if message.is_ping() || message.is_pong() => continue,
                Ok(Some(Ok(message))) => message,
                other => {
                    return Err(format!(
                        "after {} events, {answered} OKs: {other:?}",
                        ids.len()
                    ));
                }
            };
            let value: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
            match value[0].as_str() {
                Some("EVENT") if value[1] == "live" => {
                    ids.push(value[2]["id"].as_str().unwrap().to_owned());
                }
                Some("OK") if value[2] == true => answered += 1,
                _ => {
                    return Err(format!(
                        "after {} events, {answered} OKs: {value}",
                        ids.len()
                    ));
                }
            }
        }
        Ok(ids)
    }

    /// More events than the live channel holds, sent at once by several
    /// devices that also read, reach every subscriber that reads promptly
    /// whole and in one order, on a connection that stays open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_from_several_devices_reaches_every_prompt_reader_whole() {
        burst(8, 4).await;
    }

    /// The same burst with every one of the default connections in use, on
    /// the runtime the binary builds: two workers and two blocking threads,
    /// which the clients share here. A load check rather than a unit test, so
    /// it runs only when asked for:
    /// `cargo test -p wok-roomd --release -- --ignored`.
    #[test]
    #[ignore = "load check; run with --ignored"]
    fn a_burst_reaches_every_reader_with_every_default_connection_in_use() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(burst(DEFAULT_CONNECTIONS - 4, 4));
    }

    async fn burst(readers: usize, publishers: usize) {
        // 110 events and the REQ: under 120 frames a minute.
        const EACH: usize = 110;
        let total = publishers * EACH;
        let started = Instant::now();
        let f = fixture_holding(64_000_000).await;
        let room = "02".repeat(32);
        let inviter = Keys::generate();
        let devices: Vec<Keys> = (0..readers + publishers)
            .map(|_| Keys::generate())
            .collect();
        let rooms = json!([{"room":room,"inviter":inviter.public_key().to_hex(),"ends":null}]);
        let grants: Vec<Value> = devices
            .iter()
            .map(|d| json!({"room":room,"device":d.public_key().to_hex(),"expires":now()+3600,"read":true,"write":true}))
            .collect();
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})).await["ok"],
            true
        );
        let mut clients = Vec::new();
        for (n, keys) in devices.iter().enumerate() {
            let from = format!("10.0.{}.{}", n / 250, n % 250 + 1);
            let (mut client, allowed) = login_from(&f, &room, keys, "room", Some(&from)).await;
            assert!(allowed);
            client
                .send(ClientMessage::Text(
                    json!(["REQ", "live", {}]).to_string().into(),
                ))
                .await
                .unwrap();
            assert_eq!(receive(&mut client).await[0], "EOSE");
            // Signed before the burst, so signing does not pace it.
            let events: Vec<Event> = if n < readers {
                Vec::new()
            } else {
                (0..EACH)
                    .map(|i| {
                        signed(
                            keys,
                            1464,
                            &format!("burst {i}"),
                            vec![vec!["expiration".into(), (now() + 600).to_string()]],
                        )
                    })
                    .collect()
            };
            clients.push((client, events));
        }
        // A fresh lease, so the node's 15 seconds cover only the burst, and
        // renewed every five seconds as a supervisor does, for a long one.
        let sync = json!({"op":"sync","v":1,"rooms":rooms,"grants":grants});
        assert_eq!(command(&f, sync.clone()).await["ok"], true);
        let socket = f.socket.clone();
        let renewal = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                command_at(&socket, sync.clone()).await;
            }
        });
        let connected = started.elapsed();
        let mut sent = HashSet::new();
        for (_, events) in &clients {
            sent.extend(events.iter().map(|e| e.id.to_hex()));
        }
        let tasks: Vec<_> = clients
            .into_iter()
            .map(|(client, events)| {
                tokio::spawn(async move {
                    let (mut sink, mut stream) = client.split();
                    let oks = events.len();
                    let writer = tokio::spawn(async move {
                        for event in &events {
                            sink.send(ClientMessage::Text(
                                json!(["EVENT", event]).to_string().into(),
                            ))
                            .await
                            .unwrap();
                        }
                        sink
                    });
                    let read = read_burst(&mut stream, total, oks).await;
                    let _ = writer.await;
                    read
                })
            })
            .collect();
        let mut outcomes = Vec::new();
        for (n, task) in tasks.into_iter().enumerate() {
            let role = if n < readers { "reader" } else { "publisher" };
            outcomes.push((role, task.await.unwrap()));
        }
        renewal.abort();
        eprintln!(
            "{} connections: logged in after {connected:?}, burst of {total} read by all after {:?}",
            readers + publishers,
            started.elapsed() - connected
        );
        let failures: Vec<_> = outcomes
            .iter()
            .filter_map(|(role, outcome)| outcome.as_ref().err().map(|e| format!("{role}: {e}")))
            .collect();
        assert!(failures.is_empty(), "{failures:#?}");
        let mut first: Option<&Vec<String>> = None;
        for (_, outcome) in &outcomes {
            let ids = outcome.as_ref().unwrap();
            assert_eq!(ids.iter().cloned().collect::<HashSet<_>>(), sent);
            match first {
                Some(order) => assert_eq!(ids, order),
                None => first = Some(ids),
            }
        }
    }

    /// Before an event frame, access is checked again under the lock when
    /// the allowlist has changed or the last check is older than `RECHECK`,
    /// and otherwise trusted: the window a removal can take to bite.
    #[tokio::test]
    async fn access_is_checked_again_before_a_frame_on_a_change_or_once_old() {
        let f = fixture().await;
        let room = "05".repeat(32);
        let inviter = Keys::generate();
        let device = Keys::generate();
        let rooms = json!([{"room":room,"inviter":inviter.public_key().to_hex(),"ends":null}]);
        let grants = json!([{"room":room,"device":device.public_key().to_hex(),"expires":now()+3600,"read":true,"write":true}]);
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})).await["ok"],
            true
        );
        let challenge = "ab".repeat(32);
        let url = f.host.url.to_string();
        let event = signed(
            &device,
            22242,
            "",
            vec![
                vec!["challenge".into(), challenge.clone()],
                vec!["relay".into(), url.clone()],
                vec!["room".into(), room.clone()],
                vec!["mode".into(), "room".into()],
            ],
        );
        let access = work(&f.host, move |relay| {
            relay.authenticate(&event, &challenge, &url, now())
        })
        .await
        .unwrap();
        let mut changed = f.host.changes.subscribe();
        let mut checked = Instant::now();
        assert!(still_holds(&f.host, &access, &mut changed, &mut checked).await);
        // A renewal that keeps the grant is a change too: checked once and
        // marked seen, so the frames after it do not each check again.
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})).await["ok"],
            true
        );
        assert!(still_holds(&f.host, &access, &mut changed, &mut checked).await);
        assert!(!changed.has_changed().unwrap());
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":[]})).await["ok"],
            true
        );
        // The removal is a change: checked again at once.
        assert!(!still_holds(&f.host, &access, &mut changed, &mut checked).await);
        // With the change seen, a fresh check is trusted, an old one is not.
        let mut fresh = Instant::now();
        assert!(still_holds(&f.host, &access, &mut changed, &mut fresh).await);
        let mut old = Instant::now() - RECHECK;
        assert!(!still_holds(&f.host, &access, &mut changed, &mut old).await);
    }

    /// A device that follows a burst live and asks for a full page of
    /// history partway through it gets the page, its EOSE and every event of
    /// the burst, on a connection that stays open, while other devices
    /// publish more than the live channel holds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_history_page_read_during_a_burst_still_gets_the_whole_burst() {
        const PUBLISHERS: usize = 4;
        const EACH: usize = 110;
        const TOTAL: usize = PUBLISHERS * EACH;
        // A full page: 128 stored events, from two devices at 64 each.
        const SEEDERS: usize = 2;
        const SEEDED: usize = 64;
        // Live events the reader has before it asks for the page.
        const BEFORE: usize = 32;
        let f = fixture_holding(16_000_000).await;
        let room = "04".repeat(32);
        let inviter = Keys::generate();
        let devices: Vec<Keys> = (0..SEEDERS + PUBLISHERS + 1)
            .map(|_| Keys::generate())
            .collect();
        let rooms = json!([{"room":room,"inviter":inviter.public_key().to_hex(),"ends":null}]);
        let grants: Vec<Value> = devices
            .iter()
            .map(|d| json!({"room":room,"device":d.public_key().to_hex(),"expires":now()+3600,"read":true,"write":true}))
            .collect();
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})).await["ok"],
            true
        );
        // Keep renewing while the fixture signs and seeds history too.
        // On a busy builder that preparation alone can outlast the lease.
        let mut supervisor = tokio::task::JoinSet::new();
        let socket = f.socket.clone();
        let snapshot = json!({"op":"sync","v":1,"rooms":rooms,"grants":grants});
        supervisor.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                assert_eq!(command_at(&socket, snapshot.clone()).await["ok"], true);
            }
        });
        let event = |keys: &Keys, i: usize| {
            signed(
                keys,
                1464,
                &format!("event {i}"),
                vec![vec!["expiration".into(), (now() + 600).to_string()]],
            )
        };
        let authors = |keys: &[Keys]| -> Vec<String> {
            keys.iter().map(|d| d.public_key().to_hex()).collect()
        };
        let mut seeded = HashSet::new();
        for keys in &devices[..SEEDERS] {
            let (mut client, allowed) = login(&f, &room, keys, "room").await;
            assert!(allowed);
            for i in 0..SEEDED {
                let event = event(keys, i);
                seeded.insert(event.id.to_hex());
                client
                    .send(ClientMessage::Text(
                        json!(["EVENT", event]).to_string().into(),
                    ))
                    .await
                    .unwrap();
                assert_eq!(receive(&mut client).await[2], true);
            }
        }
        // The burst's subscription: its authors, whom no history matches.
        // The page's: the seeders, whom nothing live matches.
        let burst = json!({"authors": authors(&devices[SEEDERS..SEEDERS + PUBLISHERS])});
        let history = json!({"authors": authors(&devices[..SEEDERS])});
        let mut publishers = Vec::new();
        let mut sent = HashSet::new();
        for keys in &devices[SEEDERS..=SEEDERS + PUBLISHERS] {
            let (mut client, allowed) = login(&f, &room, keys, "room").await;
            assert!(allowed);
            client
                .send(ClientMessage::Text(
                    json!(["REQ", "live", burst]).to_string().into(),
                ))
                .await
                .unwrap();
            assert_eq!(receive(&mut client).await[0], "EOSE");
            publishers.push((client, Vec::new()));
        }
        let (reader, _) = publishers.pop().unwrap();
        for ((_, events), keys) in publishers.iter_mut().zip(&devices[SEEDERS..]) {
            *events = (0..EACH).map(|i| event(keys, i)).collect();
            sent.extend(events.iter().map(|e| e.id.to_hex()));
        }
        // A fresh lease, so the node's 15 seconds cover only the burst.
        assert_eq!(
            command(&f, json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})).await["ok"],
            true
        );
        let tasks: Vec<_> = publishers
            .into_iter()
            .map(|(client, events)| {
                tokio::spawn(async move {
                    let (mut sink, mut stream) = client.split();
                    let oks = events.len();
                    let writer = tokio::spawn(async move {
                        for event in &events {
                            sink.send(ClientMessage::Text(
                                json!(["EVENT", event]).to_string().into(),
                            ))
                            .await
                            .unwrap();
                        }
                        sink
                    });
                    let read = read_burst(&mut stream, TOTAL, oks).await;
                    let _ = writer.await;
                    read
                })
            })
            .collect();
        let (mut sink, mut stream) = reader.split();
        let mut page = HashSet::new();
        let mut live = HashSet::new();
        let mut asked = false;
        let mut ended = false;
        let outcome = loop {
            if ended && live.len() == TOTAL {
                break Ok(());
            }
            if !asked && live.len() >= BEFORE {
                sink.send(ClientMessage::Text(
                    json!(["REQ", "page", history]).to_string().into(),
                ))
                .await
                .unwrap();
                asked = true;
            }
            let message = match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
                Ok(Some(Ok(message))) => message,
                other => {
                    break Err(format!(
                        "page {}, live {}: {other:?}",
                        page.len(),
                        live.len()
                    ));
                }
            };
            let value: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
            let id = value[2]["id"].as_str().map(str::to_owned);
            match (value[0].as_str(), value[1].as_str(), id) {
                (Some("EVENT"), Some("live"), Some(id)) => {
                    live.insert(id);
                }
                (Some("EVENT"), Some("page"), Some(id)) if asked && !ended => {
                    page.insert(id);
                }
                (Some("EOSE"), Some("page"), _) if asked && !ended => ended = true,
                _ => {
                    break Err(format!("page {}, live {}: {value}", page.len(), live.len()));
                }
            }
        };
        let mut failures = Vec::new();
        if let Err(error) = outcome {
            failures.push(format!("history reader: {error}"));
        }
        for task in tasks {
            if let Err(error) = task.await.unwrap() {
                failures.push(format!("publisher: {error}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        assert_eq!(live, sent);
        assert_eq!(page, seeded);
        assert!(supervisor.try_join_next().is_none());
        supervisor.shutdown().await;
    }
}
