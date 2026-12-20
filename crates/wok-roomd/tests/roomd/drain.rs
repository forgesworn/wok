use super::*;
use std::collections::{BTreeMap, BTreeSet};

async fn interrupt(signal: &str) {
    let node = Node::new();
    let daemon = node.start().await;
    let room = "05".repeat(32);
    let device = Keys::generate();
    let state = snapshot(&room, &Keys::generate(), &device);
    sync(&node, &state).await;
    let mut sockets = Vec::new();
    let mut submitted = BTreeMap::new();
    let mut acked = BTreeSet::new();
    let mut rejected = BTreeSet::new();
    for i in 0..4 {
        let mut socket = open(&node, &room, &device, i).await;
        let first = message(&device, i);
        publish(&mut socket, &first).await;
        acked.insert(first.id.to_hex());
        submitted.insert(first.id.to_hex(), first);
        sockets.push(socket);
    }
    // Feed all four sockets before waiting for their replies. The number of
    // writes that cross the commit boundary before the signal is unspecified.
    for (i, socket) in sockets.iter_mut().enumerate() {
        for n in 0..25 {
            let event = message(&device, 100 * (i + 1) + n);
            socket
                .feed(Message::Text(json!(["EVENT", event]).to_string().into()))
                .await
                .unwrap();
            submitted.insert(event.id.to_hex(), event);
        }
    }
    for socket in &mut sockets {
        socket.flush().await.unwrap();
    }
    let started = Instant::now();
    daemon.signal(signal);
    tokio::time::timeout(Duration::from_secs(9), async {
        for socket in &mut sockets {
            while let Some(Ok(frame)) = socket.next().await {
                if frame.is_close() {
                    break;
                }
                if !frame.is_text() {
                    continue;
                }
                let reply: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
                assert_eq!(reply[0], "OK");
                let id = reply[1].as_str().unwrap().to_owned();
                assert!(submitted.contains_key(&id));
                if reply[2] == true {
                    assert!(acked.insert(id));
                } else {
                    rejected.insert(id);
                }
            }
        }
    })
    .await
    .unwrap();
    assert!(daemon.wait().success());
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(!node.socket().exists());
    let restarted = node.start().await;
    assert_eq!(login(&node, &room, &device).await[2], false);
    sync(&node, &state).await;
    let mut reader = open(&node, &room, &device, 5).await;
    let persisted = history(&mut reader).await;
    assert!(acked.is_subset(&persisted));
    assert!(rejected.is_disjoint(&persisted));
    assert!(persisted.iter().all(|id| submitted.contains_key(id)));
    eprintln!(
        "{signal} submitted={} acknowledged={} persisted={}",
        submitted.len(),
        acked.len(),
        persisted.len()
    );
    drop(reader);
    let mut retry = open(&node, &room, &device, 6).await;
    for event in submitted.values() {
        publish(&mut retry, event).await;
    }
    assert_eq!(history(&mut retry).await, submitted.into_keys().collect());
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
}

#[tokio::test]
async fn sigterm_during_publication() {
    interrupt("-TERM").await;
}
#[tokio::test]
async fn sigint_during_publication() {
    interrupt("-INT").await;
}
