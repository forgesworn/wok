//! Qualification through the built binary. All connections are local, each
//! with its own signed AUTH. The supervisor and clients live in this test.
use super::*;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
type Client =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn receive(client: &mut Client) -> Value {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let frame = client.next().await.expect("relay disconnected").unwrap();
            if frame.is_ping() || frame.is_pong() {
                client.flush().await.unwrap();
                continue;
            }
            assert!(frame.is_text());
            return serde_json::from_str(frame.to_text().unwrap()).unwrap();
        }
    })
    .await
    .expect("timed out waiting for a relay frame")
}

async fn send(client: &mut Client, value: Value) {
    client
        .send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

async fn open(node: &Node, room: &str, device: &Keys, index: usize) -> Client {
    let mut request = node.url().into_client_request().unwrap();
    // Simulate a local proxy with a distinct origin for each device.
    let source = format!("10.0.{}.{}", index / 250, index % 250 + 1);
    request
        .headers_mut()
        .insert("x-forwarded-for", source.parse().unwrap());
    let (mut client, _) = connect_async(request).await.unwrap();
    let challenge = receive(&mut client).await;
    assert_eq!(challenge[0], "AUTH");
    let auth = signed(
        device,
        22242,
        vec![
            vec!["challenge".into(), challenge[1].as_str().unwrap().into()],
            vec!["relay".into(), node.url()],
            vec!["room".into(), room.into()],
            vec!["mode".into(), "room".into()],
        ],
    );
    send(&mut client, json!(["AUTH", auth])).await;
    assert_eq!(receive(&mut client).await[2], true);
    client
}

fn message(device: &Keys, n: usize) -> Event {
    signed(
        device,
        1460,
        vec![
            vec!["expiration".into(), (now() + 600).to_string()],
            vec!["t".into(), n.to_string()],
        ],
    )
}

async fn publish(client: &mut Client, event: &Event) {
    send(client, json!(["EVENT", event])).await;
    let ok = receive(client).await;
    assert_eq!(ok[0], "OK");
    assert_eq!(ok[1], event.id.to_hex());
    assert_eq!(ok[2], true);
}

async fn sync(node: &Node, state: &Value) {
    assert_eq!(
        command(&node.socket(), state.clone()).await.unwrap()["ok"],
        true
    );
}

async fn history(client: &mut Client) -> std::collections::BTreeSet<String> {
    send(client, json!(["REQ", "room", {}])).await;
    let mut ids = std::collections::BTreeSet::new();
    loop {
        let msg = receive(client).await;
        assert_eq!(msg[1], "room");
        if msg[0] == "EOSE" {
            return ids;
        }
        assert_eq!(msg[0], "EVENT");
        assert!(ids.insert(msg[2]["id"].as_str().unwrap().to_owned()));
    }
}

#[tokio::test]
async fn reconnect_on_a_different_network_catches_up_and_obeys_withdrawal() {
    let node = Node::new();
    let _relay = node.start().await;
    let room = "01".repeat(32);
    let (inviter, sender, device) = (Keys::generate(), Keys::generate(), Keys::generate());
    let mut state = snapshot(&room, &inviter, &sender);
    let grant = snapshot(&room, &inviter, &device);
    state["grants"]
        .as_array_mut()
        .unwrap()
        .push(grant["grants"][0].clone());
    sync(&node, &state).await;
    let mut writer = open(&node, &room, &sender, 0).await;
    let mut reader = open(&node, &room, &device, 1).await;
    assert!(history(&mut reader).await.is_empty());
    let first = message(&sender, 0);
    publish(&mut writer, &first).await;
    assert_eq!(receive(&mut reader).await[2]["id"], first.id.to_hex());
    // Drop transport without CLOSE, then reconnect with a different origin.
    drop(reader);
    let missed = message(&sender, 1);
    publish(&mut writer, &missed).await;
    let mut reader = open(&node, &room, &device, 2).await;
    let ids = history(&mut reader).await;
    assert_eq!(
        ids,
        [first.id.to_hex(), missed.id.to_hex()]
            .into_iter()
            .collect()
    );
    let last = message(&sender, 2);
    publish(&mut writer, &last).await;
    assert_eq!(receive(&mut reader).await[2]["id"], last.id.to_hex());
    sync(&node, &snapshot(&room, &inviter, &sender)).await;
    assert_eq!(receive(&mut reader).await[0], "NOTICE");
    assert_eq!(login(&node, &room, &device).await[2], false);
}

#[tokio::test]
async fn an_offline_backup_restores_history_and_tombstones_but_no_active_lease() {
    let node = Node::new();
    let daemon = node.start().await;
    let room = "01".repeat(32);
    let closed = "02".repeat(32);
    let (inviter, device) = (Keys::generate(), Keys::generate());
    let state = snapshot(&room, &inviter, &device);
    sync(&node, &state).await;
    let mut writer = open(&node, &room, &device, 0).await;
    let event = message(&device, 0);
    publish(&mut writer, &event).await;
    assert_eq!(
        command(&node.socket(), json!({"v":1,"op":"purge","room":closed}))
            .await
            .unwrap()["ok"],
        true
    );
    drop(writer);
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
    let restored = Node::new();
    let dest = restored.private().join("rooms");
    std::fs::create_dir(&dest).unwrap();
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o700)).unwrap();
    for entry in std::fs::read_dir(node.private().join("rooms")).unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        std::fs::copy(entry.path(), dest.join(entry.file_name())).unwrap();
    }
    drop(node);
    let _relay = restored.start().await;
    assert_eq!(login(&restored, &room, &device).await[2], false);
    assert_eq!(
        command(&restored.socket(), snapshot(&closed, &inviter, &device))
            .await
            .unwrap()["error"],
        "room closed"
    );
    sync(&restored, &state).await;
    let mut reader = open(&restored, &room, &device, 1).await;
    assert_eq!(
        history(&mut reader).await,
        [event.id.to_hex()].into_iter().collect()
    );
}

/// For a comparison run, use the same clients and input on both releases.
async fn measured_run(binary: &Path, count: usize, events_per_room: usize) -> u128 {
    const ROOMS: usize = 4;
    assert_eq!(count % ROOMS, 0);
    let node = Node::new();
    let mut args = node.arguments();
    args.extend(["--max-connections".to_owned(), count.to_string()]);
    let position = args.iter().position(|a| a == "--max-bytes").unwrap();
    args[position + 1] = "33554432".into();
    let mut daemon = Daemon {
        child: Command::new(binary)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    };
    let start = Instant::now();
    while command(&node.socket(), json!({"v":1,"op":"status"}))
        .await
        .is_none()
    {
        assert!(
            start.elapsed() < Duration::from_secs(15) && daemon.child.try_wait().unwrap().is_none(),
            "benchmark relay failed to start"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let rooms: Vec<_> = (1..=ROOMS).map(|n| format!("{n:064x}")).collect();
    let keys: Vec<_> = (0..count).map(|_| Keys::generate()).collect();
    let specs: Vec<_> = rooms
        .iter()
        .enumerate()
        .map(|(i, r)| json!({"room":r,"inviter":keys[i].public_key().to_hex(),"ends":null}))
        .collect();
    let grants: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            json!({"room":rooms[i%ROOMS], "device":k.public_key().to_hex(),
            "expires":now()+3600, "read":true, "write":true})
        })
        .collect();
    let state = json!({"v":1,"op":"sync","rooms":specs,"grants":grants});
    sync(&node, &state).await;
    let mut supervisor = tokio::task::JoinSet::new();
    let socket = node.socket();
    supervisor.spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert_eq!(command(&socket, state.clone()).await.unwrap()["ok"], true);
        }
    });
    let batches: Vec<Vec<_>> = keys[..ROOMS]
        .iter()
        .map(|k| (0..events_per_room).map(|n| message(k, n)).collect())
        .collect();
    let mut writers = Vec::new();
    let mut waiting = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        let mut client = open(&node, &rooms[i % ROOMS], key, i).await;
        if i < ROOMS {
            writers.push(client);
        } else {
            assert!(history(&mut client).await.is_empty());
            let expected: Vec<_> = batches[i % ROOMS].iter().map(|e| e.id.to_hex()).collect();
            waiting.push((client, expected));
        }
    }
    let mut readers = tokio::task::JoinSet::new();
    for (mut client, expected) in waiting {
        readers.spawn(async move {
            for id in expected {
                let next = receive(&mut client).await;
                assert_eq!(next[0], "EVENT");
                assert_eq!(next[1], "room");
                assert_eq!(next[2]["id"], id);
            }
            client
        });
    }
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for (mut writer, events) in writers.into_iter().zip(batches) {
        tasks.spawn(async move {
            for event in events {
                publish(&mut writer, &event).await;
            }
            writer
        });
    }
    let mut connections = Vec::new();
    while let Some(result) = tasks.join_next().await {
        connections.push(result.unwrap());
    }
    while let Some(result) = readers.join_next().await {
        connections.push(result.unwrap());
    }
    let elapsed = started.elapsed().as_micros();
    assert_eq!(connections.len(), count);
    assert!(supervisor.try_join_next().is_none());
    supervisor.shutdown().await;
    drop(connections);
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
    eprintln!(
        "connections={count} rooms={ROOMS} writes={} verified_deliveries={} elapsed_us={elapsed}",
        ROOMS * events_per_room,
        (count - ROOMS) * events_per_room
    );
    elapsed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "release load check"]
async fn multi_room_load() {
    let binary = Path::new(env!("CARGO_BIN_EXE_wok-roomd"));
    for count in [128, 256] {
        measured_run(binary, count, 64).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the preceding release binary"]
async fn previous_release_regression() {
    let previous = PathBuf::from(
        std::env::var_os("WOK_PREVIOUS_ROOMD").expect("supply a verified release binary"),
    );
    let candidate = Path::new(env!("CARGO_BIN_EXE_wok-roomd"));
    assert_ne!(
        previous.canonicalize().unwrap(),
        candidate.canonicalize().unwrap()
    );
    let mut samples = [Vec::new(), Vec::new()];
    for round in 0..6 {
        for index in [round % 2, 1 - round % 2] {
            let binary = if index == 0 {
                previous.as_path()
            } else {
                candidate
            };
            let micros = measured_run(binary, 128, 48).await;
            if round > 0 {
                samples[index].push(micros);
            }
        }
    }
    for series in &mut samples {
        series.sort_unstable();
    }
    eprintln!("previous_us={:?} candidate_us={:?}", samples[0], samples[1]);
    // Keep some allowance for noisy CI runners. A miss needs investigation.
    assert!(
        samples[1][2] * 100 <= samples[0][2] * 125,
        "median delivery time regressed by more than 25%"
    );
}

fn resident_kib(pid: u32) -> u64 {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[tokio::test]
#[ignore = "30-minute soak of a separate relay process"]
async fn room_soak() {
    let duration = Duration::from_secs(
        std::env::var("WOK_SOAK_SECONDS").map_or(30 * 60, |s| s.parse().unwrap()),
    );
    assert!(duration >= Duration::from_secs(10));
    let node = Node::new();
    let mut args = node.arguments();
    let position = args.iter().position(|a| a == "--max-bytes").unwrap();
    args[position + 1] = "33554432".into();
    let daemon = node.spawn(&args);
    let starting = Instant::now();
    while command(&node.socket(), json!({"v":1,"op":"status"}))
        .await
        .is_none()
    {
        assert!(starting.elapsed() < Duration::from_secs(15));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let room = "04".repeat(32);
    let inviter = Keys::generate();
    let device = Keys::generate();
    let renew = || snapshot(&room, &inviter, &device);
    sync(&node, &renew()).await;
    let mut writer = open(&node, &room, &device, 0).await;
    let mut reader = open(&node, &room, &device, 1).await;
    send(&mut reader, json!(["REQ","stream",{"limit":0}])).await;
    assert_eq!(receive(&mut reader).await[0], "EOSE");
    let start = Instant::now();
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut delivered = 0;
    let mut window = Vec::new();
    let initial = resident_kib(daemon.child.id());
    let mut peak = initial;
    let mut worst_p99 = 0;
    loop {
        interval.tick().await;
        if delivered % 2 == 0 {
            sync(&node, &renew()).await;
        }
        let event = message(&device, delivered);
        let sent = Instant::now();
        publish(&mut writer, &event).await;
        let next = receive(&mut reader).await;
        assert_eq!(next[0], "EVENT");
        assert_eq!(next[2]["id"], event.id.to_hex());
        window.push(sent.elapsed().as_micros());
        delivered += 1;
        if delivered % 30 == 0 || start.elapsed() >= duration {
            window.sort_unstable();
            let rss = resident_kib(daemon.child.id());
            peak = peak.max(rss);
            worst_p99 = worst_p99.max(window[window.len() * 99 / 100]);
            eprintln!(
                "{}",
                json!({"seconds":start.elapsed().as_secs(),"delivered":delivered,
                "rssKiB":rss,"peakKiB":peak,"initialKiB":initial,"worstWindowP99us":worst_p99,"p50us":window[window.len()/2],
                "p95us":window[window.len()*95/100],"p99us":window[window.len()*99/100]})
            );
            window.clear();
            if start.elapsed() >= duration {
                break;
            }
        }
    }
    daemon.signal("-TERM");
    assert!(daemon.wait().success());
}
