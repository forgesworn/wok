//! On a quiet host, set WOK_BASE_ROOMD and optionally WOK_CANDIDATE_ROOMD,
//! raise the file limit, then run the ignored comparison in release mode.
//! Round zero warms both binaries. Every run uses a fresh store and the
//! same pre-signed events. Each connection stays below 120 frames/minute.
use super::qualification::{Client, open, receive, send, sync};
use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const ROOMS: usize = 4;
const COMPETITORS: usize = 8;
const READERS: usize = 3;
const EVENTS: usize = 112;
const IDLE: usize = 256;

type Writes = Vec<(String, Message)>;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn competing_publishers_see_ok_before_self_delivery_on_both_subscriptions() {
    const PUBLISHERS: usize = 4;
    const EACH: usize = 3;
    let node = Node::new();
    let _daemon = node.start().await;
    let device = Keys::generate();
    let room = "01".repeat(32);
    sync(&node, &snapshot(&room, &Keys::generate(), &device)).await;
    let mut clients = Vec::new();
    let mut expected = HashSet::new();
    for i in 0..PUBLISHERS {
        let mut client = open(&node, &room, &device, i).await;
        for sub in ["first", "second"] {
            send(&mut client, json!(["REQ",sub,{"kinds":[1460]}])).await;
            assert_eq!(receive(&mut client).await, json!(["EOSE", sub]));
        }
        let mut events = Vec::new();
        for seq in 0..EACH {
            let body = format!(
                "{i}-{seq}{}",
                if seq == 1 {
                    "x".repeat(66_000)
                } else {
                    String::new()
                }
            );
            let event = EventBuilder::new(Kind::from(1460u16), body)
                .tag(Tag::expiration(Timestamp::from_secs(now() + 600)))
                .finalize(&device)
                .unwrap();
            assert!(expected.insert(event.id.to_hex()));
            events.push(event);
        }
        clients.push((client, events));
    }
    let mut tasks = JoinSet::new();
    for (mut client, events) in clients {
        tasks.spawn(async move {
            let mut acked = HashSet::new();
            let own: HashSet<_> = events.iter().map(|e| e.id.to_hex()).collect();
            for event in &events {
                send(&mut client, json!(["EVENT", event])).await;
            }
            let mut order = [Vec::new(), Vec::new()];
            for _ in 0..EACH * (1 + 2 * PUBLISHERS) {
                let value = receive(&mut client).await;
                match value[0].as_str() {
                    Some("OK") => {
                        assert_eq!(value[2], true);
                        assert!(acked.insert(value[1].as_str().unwrap().to_owned()));
                    }
                    Some("EVENT") => {
                        let id = value[2]["id"].as_str().unwrap();
                        assert!(!own.contains(id) || acked.contains(id));
                        let subscription = match value[1].as_str() {
                            Some("first") => 0,
                            Some("second") => 1,
                            _ => panic!("wrong subscription"),
                        };
                        order[subscription].push(id.to_owned());
                    }
                    _ => panic!("unexpected relay frame"),
                }
            }
            assert_eq!(acked, own);
            let [first, second] = order;
            assert_eq!(first, second);
            first
        });
    }
    let orders = tasks.join_all().await;
    assert_eq!(orders[0].len(), expected.len());
    assert_eq!(orders[0].iter().cloned().collect::<HashSet<_>>(), expected);
    assert!(orders.iter().all(|order| order == &orders[0]));
}

struct Fixture {
    rooms: Vec<String>,
    keys: Vec<Keys>,
    state: Value,
    writes: Vec<Vec<Writes>>,
}

impl Fixture {
    fn new() -> Self {
        let rooms: Vec<_> = (1..=ROOMS).map(|n| format!("{n:064x}")).collect();
        let keys: Vec<_> = (0..IDLE).map(|_| Keys::generate()).collect();
        let specs = rooms
            .iter()
            .zip(&keys)
            .map(|(r, k)| json!({"room":r, "inviter":k.public_key().to_hex(), "ends":null}))
            .collect::<Vec<_>>();
        let grants = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                json!({"room":rooms[i%ROOMS], "device":k.public_key().to_hex(),
                "expires":now()+3600, "read":true, "write":true})
            })
            .collect::<Vec<_>>();
        let state = json!({"v":1,"op":"sync","rooms":specs,"grants":grants});
        let writes = [1, COMPETITORS, COMPETITORS, 1]
            .into_iter()
            .enumerate()
            .map(|(room, count)| {
                (0..count)
                    .map(|publisher| {
                        (0..EVENTS)
                            .map(|seq| {
                                let event = signed(
                                    &keys[publisher * ROOMS + room],
                                    1460,
                                    vec![
                                        vec!["expiration".into(), (now() + 3600).to_string()],
                                        vec!["t".into(), seq.to_string()],
                                    ],
                                );
                                (
                                    event.id.to_hex(),
                                    Message::Text(json!(["EVENT", event]).to_string().into()),
                                )
                            })
                            .collect()
                    })
                    .collect()
            })
            .collect();
        Self {
            rooms,
            keys,
            state,
            writes,
        }
    }

    async fn connect(&self, node: &Node, index: usize) -> Client {
        open(node, &self.rooms[index % ROOMS], &self.keys[index], index).await
    }
}

async fn start(node: &Node, binary: &Path) -> Daemon {
    let mut args = node.arguments();
    args.extend(["--max-connections".to_owned(), IDLE.to_string()]);
    let max = args.iter().position(|arg| arg == "--max-bytes").unwrap();
    args[max + 1] = "134217728".into();
    let mut daemon = Daemon {
        child: Command::new(binary)
            .args(args)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    };
    let start = Instant::now();
    while command(&node.socket(), json!({"v":1,"op":"status"}))
        .await
        .is_none()
    {
        assert!(
            start.elapsed() < Duration::from_secs(10) && daemon.child.try_wait().unwrap().is_none()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    daemon
}

async fn metrics(node: &Node) -> Value {
    let mut status = command(&node.socket(), json!({"v":1,"op":"status"}))
        .await
        .unwrap();
    assert_eq!(status["ok"], true);
    assert_eq!(status["result"]["leaseActive"], true);
    status["result"]["metrics"].take()
}

// POSIX ps shows whole seconds on some hosts. A zero there can mean
// consumption below one tick of the tool. macOS also prints hundredths.
fn process_sample(pid: u32) -> (f64, u64) {
    let ps = Command::new("ps")
        .args(["-o", "time=,rss=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    assert!(ps.status.success());
    let line = String::from_utf8(ps.stdout).unwrap();
    let mut fields = line.split_whitespace();
    let secs = fields
        .next()
        .unwrap()
        .split(':')
        .fold(0.0, |s, n| s * 60.0 + n.parse::<f64>().unwrap());
    (secs, fields.next().unwrap().parse().unwrap())
}

fn percentiles(mut times: Vec<u128>) -> Value {
    times.sort_unstable();
    let rank = |p: usize| times[(times.len() * p).div_ceil(100) - 1];
    json!({"samples":times.len(),"p50":rank(50),"p95":rank(95),"p99":rank(99),"max":rank(100)})
}

#[derive(Default)]
struct Timings {
    ack: Vec<u128>,
    delivery: Vec<u128>,
}

impl Timings {
    fn report(self) -> Value {
        json!({"ackUs":percentiles(self.ack), "deliveryUs":percentiles(self.delivery)})
    }
}

struct RoomLoad {
    writers: Vec<(Client, Writes)>,
    readers: Vec<Client>,
}

struct Observations {
    sends: Vec<Vec<(String, Instant, Instant)>>,
    reads: Vec<Vec<(String, Instant)>>,
}

impl Observations {
    // Competing publishers may arrive in any interleaving. Require
    // publisher FIFO, every expected id exactly once and the very same
    // interleaving at every reader.
    fn verify(self, times: &mut Timings) {
        let order: Vec<_> = self.reads[0].iter().map(|(id, _)| id).collect();
        let rank: HashMap<_, _> = order.iter().enumerate().map(|(n, id)| (*id, n)).collect();
        let mut sent = HashMap::new();
        for stream in &self.sends {
            let mut last = None;
            for (id, start, end) in stream {
                assert!(sent.insert(id, start).is_none());
                let n = rank[id];
                assert!(last.is_none_or(|i| i < n));
                last = Some(n);
                times.ack.push(end.duration_since(*start).as_micros());
            }
        }
        assert_eq!(order.len(), sent.len());
        assert_eq!(rank.len(), sent.len());
        for reader in &self.reads {
            assert!(reader.iter().map(|(id, _)| id).eq(order.iter().copied()));
            for (id, arrival) in reader {
                times
                    .delivery
                    .push(arrival.duration_since(*sent[id]).as_micros());
            }
        }
    }
}

impl RoomLoad {
    async fn prepare(node: &Node, fixture: &Fixture, room: usize) -> Self {
        let mut writers = Vec::new();
        let mut readers = Vec::new();
        for (i, writes) in fixture.writes[room].iter().enumerate() {
            writers.push((
                fixture.connect(node, i * ROOMS + room).await,
                writes.clone(),
            ));
        }
        for i in 0..READERS {
            let mut client = fixture
                .connect(node, (COMPETITORS + i) * ROOMS + room)
                .await;
            send(&mut client, json!(["REQ","live",{"limit":0}])).await;
            assert_eq!(receive(&mut client).await, json!(["EOSE", "live"]));
            readers.push(client);
        }
        Self { writers, readers }
    }

    async fn run(self, pace: Option<Arc<Semaphore>>) -> Observations {
        let count = self.writers.len() * EVENTS;
        let mut readers = JoinSet::new();
        for mut reader in self.readers {
            readers.spawn(async move {
                let mut reads = Vec::with_capacity(count);
                for _ in 0..count {
                    let msg = receive(&mut reader).await;
                    let arrival = Instant::now();
                    assert_eq!(msg[0], "EVENT");
                    assert_eq!(msg[1], "live");
                    reads.push((msg[2]["id"].as_str().unwrap().to_owned(), arrival));
                }
                reads
            });
        }
        let mut writers = JoinSet::new();
        for (mut writer, events) in self.writers {
            let pace = pace.clone();
            writers.spawn(async move {
                let mut sends = Vec::with_capacity(EVENTS);
                for (id, msg) in events {
                    if let Some(pace) = &pace
                        && count == EVENTS
                    {
                        pace.acquire_many(2 * COMPETITORS as u32)
                            .await
                            .unwrap()
                            .forget();
                    }
                    let sent = Instant::now();
                    writer.send(msg).await.unwrap();
                    let ack = receive(&mut writer).await;
                    let end = Instant::now();
                    assert_eq!(ack[0], "OK");
                    assert_eq!(ack[1], id);
                    assert_eq!(ack[2], true);
                    if let Some(pace) = &pace
                        && count > EVENTS
                    {
                        pace.add_permits(1);
                    }
                    sends.push((id, sent, end));
                }
                sends
            });
        }
        Observations {
            sends: writers.join_all().await,
            reads: readers.join_all().await,
        }
    }
}

async fn measure(node: &Node, pid: u32, fixture: &Fixture, contended: bool) -> Value {
    // One writer alone. Then two busy rooms with competing writers, plus
    // one quiet neighbour paced at one write per 16 busy acknowledgements.
    let rooms = if contended { 1..ROOMS } else { 0..1 };
    let mut loads = Vec::new();
    for room in rooms {
        loads.push(RoomLoad::prepare(node, fixture, room).await);
    }
    sync(node, &fixture.state).await;
    let before = metrics(node).await;
    let (cpu, rss) = process_sample(pid);
    let pace = contended.then(|| Arc::new(Semaphore::new(0)));
    let start = Instant::now();
    let observations =
        futures_util::future::join_all(loads.into_iter().map(|room| room.run(pace.clone()))).await;
    let elapsed = start.elapsed();
    let (end_cpu, end_rss) = process_sample(pid);
    let after = metrics(node).await;
    let mut busy = Timings::default();
    let mut quiet = Timings::default();
    for result in observations {
        if contended && result.sends.len() == 1 {
            result.verify(&mut quiet);
        } else {
            result.verify(&mut busy);
        }
    }
    let writes = busy.ack.len() + quiet.ack.len();
    assert_eq!(after["laggedConnections"], 0);
    for (key, expected) in [
        ("eventsStored", writes),
        ("eventsDelivered", writes * READERS),
    ] {
        assert_eq!(
            after[key].as_u64().unwrap() - before[key].as_u64().unwrap(),
            expected as u64
        );
    }
    json!({
        "phase":if contended {"competing"} else {"single"},
        "writes":writes,"deliveries":writes*READERS,
        "elapsedUs":elapsed.as_micros(),"writesPerSec":(writes as f64/elapsed.as_secs_f64()).round(),
        "senders":busy.report(),"quiet":contended.then(||quiet.report()),
        "cpuMs":((end_cpu-cpu)*1000.0).round(),"rssKiB":[rss,end_rss],
        "walBytes":[before["walBytes"],after["walBytes"]],
        "peakReaderBacklog":after["peakReaderBacklog"],"storage":after["storage"],
    })
}

async fn idle(node: &Node, pid: u32, fixture: &Fixture, candidate: bool) -> Value {
    let mut sockets = Vec::new();
    for i in 0..IDLE {
        sockets.push(fixture.connect(node, i).await);
    }
    sync(node, &fixture.state).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = metrics(node).await;
    assert_eq!(before["activeConnections"], IDLE);
    let (cpu, rss) = process_sample(pid);
    let start = Instant::now();
    tokio::time::sleep(Duration::from_secs(5)).await;
    sync(node, &fixture.state).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let elapsed = start.elapsed().as_secs_f64();
    let (end_cpu, end_rss) = process_sample(pid);
    let after = metrics(node).await;
    assert_eq!(after["activeConnections"], IDLE);
    let checks = if candidate {
        after["idleChecks"].as_u64().unwrap() - before["idleChecks"].as_u64().unwrap()
    } else {
        // This version has a fixed 250 ms timer, no check counter.
        (4.0 * IDLE as f64 * elapsed).round() as u64
    };
    drop(sockets);
    json!({"phase":"idle","connections":IDLE,"seconds":elapsed,
        "idleChecks":checks,"estimated":!candidate,"checksPerConnectionSec":checks as f64/(IDLE as f64*elapsed),
        "cpuMs":((end_cpu-cpu)*1000.0).round(),"rssKiB":[rss,end_rss]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "set WOK_BASE_ROOMD and optionally WOK_CANDIDATE_ROOMD to compare release binaries"]
async fn four_room_contention() {
    // scripts/check-roomd includes ignored tests, even without a baseline
    // from the same source tree.
    let Some(base) = std::env::var_os("WOK_BASE_ROOMD") else {
        eprintln!("Skipping contention comparison without WOK_BASE_ROOMD");
        return;
    };
    let bins = [
        PathBuf::from(base),
        std::env::var_os("WOK_CANDIDATE_ROOMD")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_wok-roomd"))),
    ];
    assert_ne!(
        bins[0].canonicalize().unwrap(),
        bins[1].canonicalize().unwrap()
    );
    let fixture = Fixture::new();
    for round in 0..=5 {
        for index in [round % 2, 1 - round % 2] {
            tokio::time::timeout(Duration::from_secs(60), async {
                let node = Node::new();
                let daemon = start(&node, &bins[index]).await;
                let pid = daemon.child.id();
                sync(&node, &fixture.state).await;
                let emit = |mut row: Value| {
                    row["binary"] = json!(["base", "candidate"][index]);
                    row["round"] = json!(round);
                    eprintln!("room-bench {row}");
                };
                for contended in [false, true] {
                    emit(measure(&node, pid, &fixture, contended).await);
                }
                emit(idle(&node, pid, &fixture, index == 1).await);
                daemon.signal("-TERM");
                assert!(daemon.wait().success());
            })
            .await
            .expect("bounded run");
        }
    }
}
