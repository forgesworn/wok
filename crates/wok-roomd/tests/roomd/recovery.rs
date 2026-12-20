//! A client with its own inventory. No relay internals are linked into
//! the protocol exchange.
use super::*;
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use std::collections::BTreeSet;

fn inventory(events: &[Event]) -> (Negentropy<'static, NegentropyStorageVector>, String) {
    let mut items = NegentropyStorageVector::new();
    for event in events {
        items
            .insert(
                event.created_at.as_secs(),
                Id::from_byte_array(event.id.to_bytes()),
            )
            .unwrap();
    }
    items.seal().unwrap();
    let mut state = Negentropy::owned(items, 65536).unwrap();
    let initial = hex::encode(state.initiate().unwrap());
    (state, initial)
}

async fn missing(socket: &mut Client, local: &[Event]) -> BTreeSet<String> {
    let (mut state, initial) = inventory(local);
    send(socket, json!(["NEG-OPEN","n",{"kinds":[1460]},initial])).await;
    let mut have = Vec::new();
    let mut need = Vec::new();
    loop {
        let reply = receive(socket).await;
        assert_eq!(reply[0], "NEG-MSG", "{reply}");
        assert_eq!(reply[1], "n");
        let msg = hex::decode(reply[2].as_str().unwrap()).unwrap();
        let Some(response) = state
            .reconcile_with_ids(&msg, &mut have, &mut need)
            .unwrap()
        else {
            break;
        };
        send(socket, json!(["NEG-MSG", "n", hex::encode(response)])).await;
    }
    send(socket, json!(["NEG-CLOSE", "n"])).await;
    assert!(have.is_empty());
    need.iter().map(|id| hex::encode(**id)).collect()
}

#[tokio::test]
async fn offline_reader_converges_despite_reordering_retries_and_transport_loss() {
    let node = Node::new();
    let _daemon = node.start().await;
    let room = "31".repeat(32);
    let other = "32".repeat(32);
    let device = Keys::generate();
    let inviter = Keys::generate();
    let mut state = snapshot(&room, &inviter, &device);
    let second = snapshot(&other, &inviter, &device);
    for field in ["rooms", "grants"] {
        state[field]
            .as_array_mut()
            .unwrap()
            .push(second[field][0].clone());
    }
    sync(&node, &state).await;
    let mut client = open(&node, &room, &device, 1).await;
    let mut neighbour = open(&node, &other, &device, 2).await;
    publish(&mut neighbour, &message(&device, 500)).await;
    let ts = now();
    let events: Vec<_> = (0..90)
        .map(|n| message_at(&device, ts - (n % 5) as u64, n))
        .collect();
    for event in events.iter().rev().chain(events.iter().take(3)) {
        publish(&mut client, event).await;
    }
    let (_, initial) = inventory(&[]);
    send(&mut client, json!(["NEG-OPEN", "n", {}, initial])).await;
    assert_eq!(receive(&mut client).await[0], "NEG-MSG");
    send(&mut client, json!(["PAGE","p",{"limit":3}])).await;
    assert!(read_page(&mut client, "p").await.1);
    drop(client);
    sync(&node, &state).await;
    let mut client = open(&node, &room, &device, 3).await;
    send(&mut client, json!(["NEG-MSG", "n", initial])).await;
    assert_eq!(receive(&mut client).await[0], "NEG-ERR");
    send(&mut client, json!(["NEXT", "p"])).await;
    assert_eq!(receive(&mut client).await[0], "CLOSED");
    let mut local: Vec<_> = events.iter().step_by(3).cloned().collect();
    let ids = missing(&mut client, &local).await;
    assert_eq!(ids.len(), 60);
    send(&mut client, json!(["REQ","fetch",{"ids":ids}])).await;
    loop {
        let frame = receive(&mut client).await;
        assert_eq!(frame[1], "fetch");
        if frame[0] == "EOSE" {
            break;
        }
        let event: Event = serde_json::from_value(frame[2].clone()).unwrap();
        event.verify().unwrap();
        assert!(ids.contains(&event.id.to_hex()));
        local.push(event);
    }
    let set = |items: &[Event]| items.iter().map(|e| e.id.to_hex()).collect::<BTreeSet<_>>();
    assert_eq!(local.len(), 90);
    assert_eq!(set(&local), set(&events));
    assert!(missing(&mut client, &local).await.is_empty());
}

#[tokio::test]
async fn stale_rounds_stop_on_expiry_deletion_and_revocation() {
    let node = Node::new();
    let _daemon = node.start().await;
    let room = "33".repeat(32);
    let device = Keys::generate();
    let inviter = Keys::generate();
    let mut state = snapshot(&room, &inviter, &device);
    sync(&node, &state).await;
    let mut client = open(&node, &room, &device, 1).await;
    let mut writer = open(&node, &room, &device, 2).await;
    let retained = message(&device, 1);
    publish(&mut writer, &retained).await;
    let end = now() + 3;
    let short = signed(
        &device,
        1460,
        vec![vec!["expiration".into(), end.to_string()]],
    );
    publish(&mut writer, &short).await;
    let (_, initial) = inventory(&[]);
    let open = json!(["NEG-OPEN","n",{"kinds":[1460]},initial]);
    let next = json!(["NEG-MSG", "n", initial]);
    send(&mut client, open.clone()).await;
    assert_eq!(receive(&mut client).await[0], "NEG-MSG");
    tokio::time::sleep(Duration::from_secs(end.saturating_sub(now()))).await;
    send(&mut client, next.clone()).await;
    let expired = receive(&mut client).await;
    assert_eq!(expired[0], "NEG-ERR");
    assert!(expired[2].as_str().unwrap().contains("changed"));
    send(&mut client, open.clone()).await;
    assert_eq!(receive(&mut client).await[0], "NEG-MSG");
    let deletion = signed(
        &device,
        5,
        vec![
            vec!["e".into(), retained.id.to_hex()],
            vec!["expiration".into(), (now() + 300).to_string()],
        ],
    );
    publish(&mut writer, &deletion).await;
    send(&mut client, next).await;
    assert_eq!(receive(&mut client).await[0], "NEG-ERR");
    assert!(missing(&mut client, &[]).await.is_empty());
    for n in 2..5 {
        publish(&mut writer, &message(&device, n)).await;
    }
    send(&mut client, open).await;
    assert_eq!(receive(&mut client).await[0], "NEG-MSG");
    send(&mut client, json!(["PAGE","p",{"limit":1}])).await;
    assert!(read_page(&mut client, "p").await.1);
    state["grants"] = json!([]);
    sync(&node, &state).await;
    assert_eq!(receive(&mut client).await[0], "NOTICE");
    assert_eq!(login(&node, &room, &device).await[2], false);
}

#[tokio::test]
async fn oversized_reconciliation_uses_pages_and_deduplicates_live_overlap() {
    let room = "34".repeat(32);
    let (node, _daemon, device, _, expected) = store_same_timestamp_burst(&room).await;
    let mut client = open(&node, &room, &device, 4).await;
    let (_, initial) = inventory(&[]);
    send(&mut client, json!(["NEG-OPEN", "wide", {}, initial])).await;
    let err = receive(&mut client).await;
    assert_eq!(err[0], "NEG-ERR");
    assert!(err[2].as_str().unwrap().contains("PAGE"));
    let state = snapshot(&room, &Keys::generate(), &device);
    sync(&node, &state).await;
    let mut writer = open(&node, &room, &device, 5).await;
    send(&mut client, json!(["REQ","live",{"limit":0}])).await;
    assert_eq!(receive(&mut client).await[0], "EOSE");
    send(&mut client, json!(["PAGE", "p", {}])).await;
    let (first, more) = read_page(&mut client, "p").await;
    assert!(more);
    let mut seen: BTreeSet<_> = first.into_iter().collect();
    let late = message_at(&device, now() - 60, 991);
    publish(&mut writer, &late).await;
    let frame = receive(&mut client).await;
    assert_eq!(frame[1], "live");
    assert!(seen.insert(frame[2]["id"].as_str().unwrap().into()));
    send(&mut client, json!(["NEXT", "p"])).await;
    let (last, more) = read_page(&mut client, "p").await;
    assert!(!more);
    assert_eq!(last, [expected[128].clone(), late.id.to_hex()]);
    seen.extend(last);
    assert_eq!(
        seen,
        expected.into_iter().chain([late.id.to_hex()]).collect()
    );
}

#[tokio::test]
async fn no_new_snapshot_closes_an_idle_pager_at_the_lease_deadline() {
    let node = Node::new();
    let _daemon = node.start().await;
    let device = Keys::generate();
    let room = "35".repeat(32);
    let start = Instant::now();
    sync(&node, &snapshot(&room, &Keys::generate(), &device)).await;
    let mut socket = open(&node, &room, &device, 6).await;
    let msg = tokio::time::timeout(Duration::from_secs(18), async {
        socket.next().await.unwrap().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(msg.to_text().unwrap()).unwrap()[0],
        "NOTICE"
    );
    assert!((15..=17).contains(&start.elapsed().as_secs()));
    assert_eq!(login(&node, &room, &device).await[2], false);
}
