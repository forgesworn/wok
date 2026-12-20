use super::*;

struct Member {
    node: Fixture,
    room: String,
    inviter: Keys,
    device: Keys,
}

impl Member {
    async fn new() -> Self {
        let node = fixture_holding(8_000_000).await;
        let room = "01".repeat(32);
        let inviter = Keys::generate();
        let device = Keys::generate();
        let rooms = json!([{"room":room,"inviter":inviter.public_key().to_hex(),"ends":null},
                           {"room":"02".repeat(32),"inviter":inviter.public_key().to_hex(),"ends":null}]);
        let grants = json!([{"room":room,"device":device.public_key().to_hex(),"expires":now()+3600,"read":true,"write":true}]);
        assert_eq!(
            command(
                &node,
                json!({"op":"sync","v":1,"rooms":rooms,"grants":grants})
            )
            .await["ok"],
            true
        );
        Self {
            node,
            room,
            inviter,
            device,
        }
    }

    async fn connect(&self) -> Client {
        let (client, allowed) = login(&self.node, &self.room, &self.device, "room").await;
        assert!(allowed);
        client
    }
}

async fn write(client: &mut Client, value: Value) {
    client
        .send(ClientMessage::Text(value.to_string().into()))
        .await
        .unwrap();
}

fn note(keys: &Keys, kind: u16, at: u64, i: usize) -> Event {
    EventBuilder::new(Kind::from(kind), format!("note {i}"))
        .custom_created_at(Timestamp::from_secs(at))
        .tags([Tag::parse(vec!["expiration".to_string(), (now() + 600).to_string()]).unwrap()])
        .finalize(keys)
        .unwrap()
}

#[tokio::test]
async fn history_is_the_same_newest_distinct_page_in_either_filter_order() {
    let m = Member::new().await;
    let mut first = m.connect().await;
    let mut second = m.connect().await;
    let at = now();
    let mut expected = Vec::new();
    for i in 0..129 {
        let event = if i == 128 {
            note(&m.device, 1462, at, i)
        } else {
            note(&m.device, 1460, at - 60, i)
        };
        expected.push((
            std::cmp::Reverse(event.created_at.as_secs()),
            event.id.to_hex(),
        ));
        let client = if i < 64 { &mut first } else { &mut second };
        write(client, json!(["EVENT", event])).await;
        assert_eq!(receive(client).await[2], true);
    }
    expected.sort();
    let mut reader = m.connect().await;
    for (a, b) in [(1460, 1462), (1462, 1460)] {
        write(
            &mut reader,
            json!(["REQ","page",{"kinds":[a]},{"kinds":[b]},{"kinds":[1462],"limit":1}]),
        )
        .await;
        for (_, id) in expected.iter().take(128) {
            let msg = receive(&mut reader).await;
            assert_eq!(msg[0], "EVENT");
            assert_eq!(msg[2]["id"], *id);
        }
        assert_eq!(receive(&mut reader).await, json!(["EOSE", "page"]));
    }
}

#[tokio::test]
async fn rejected_replacement_stops_the_previous_subscription() {
    let m = Member::new().await;
    let mut client = m.connect().await;
    write(&mut client, json!(["REQ","sub",{"kinds":[1460]}])).await;
    assert_eq!(receive(&mut client).await[0], "EOSE");
    write(&mut client, json!(["REQ","sub",{"kinds":"mistyped"}])).await;
    let response = receive(&mut client).await;
    assert_eq!(response[0], "CLOSED");
    assert_eq!(response[1], "sub");
    write(
        &mut client,
        json!(["EVENT", note(&m.device, 1460, now(), 0)]),
    )
    .await;
    assert_eq!(receive(&mut client).await[2], true);
    // The socket drains queued live events before processing another frame.
    write(&mut client, json!(["REQ","marker",{"limit":0}])).await;
    assert_eq!(receive(&mut client).await, json!(["EOSE", "marker"]));
}

#[tokio::test]
async fn another_rooms_burst_does_not_interrupt_a_quiet_reader() {
    let m = Member::new().await;
    let mut client = m.connect().await;
    write(&mut client, json!(["REQ", "sub", {}])).await;
    assert_eq!(receive(&mut client).await[0], "EOSE");
    // Fill another room's queue before the current-thread executor can poll the reader.
    let other = m.node.host.live.subscribe(&"02".repeat(32), Door::Room);
    let mut lagging = other.subscribe();
    for i in 0..129 {
        let event = note(&m.device, 1460, now(), i);
        let live = Live {
            room: "02".repeat(32),
            door: Door::Room,
            json: event.as_json().into(),
            event,
        };
        m.node.host.live.publish(live);
    }
    assert!(matches!(
        lagging.try_recv(),
        Err(broadcast::error::TryRecvError::Lagged(1))
    ));
    write(&mut client, json!(["REQ","marker",{"limit":0}])).await;
    assert_eq!(receive(&mut client).await, json!(["EOSE", "marker"]));
}

#[tokio::test]
#[ignore = "fills the loopback socket buffers and waits for a write timeout"]
async fn a_stalled_socket_releases_its_slot_while_another_reader_keeps_up() {
    let m = Member::new().await;
    let mut slow = m.connect().await;
    let mut fast = m.connect().await;
    let mut writer = m.connect().await;
    for i in 0..16 {
        let id = i.to_string();
        write(&mut slow, json!(["REQ",id,{"limit":0}])).await;
        assert_eq!(receive(&mut slow).await, json!(["EOSE", id]));
    }
    // Keep the stalled client open without draining any of its frames.
    // Hold the spare permits so that the next one comes from a session.
    let slots = &m.node.host.slots;
    let _spares = slots
        .acquire_many(slots.available_permits() as u32)
        .await
        .unwrap();
    write(&mut fast, json!(["REQ","live",{"limit":0}])).await;
    assert_eq!(receive(&mut fast).await, json!(["EOSE", "live"]));
    let body = "x".repeat(150_000);
    for i in 0..20 {
        let event = signed(
            &m.device,
            1460,
            &format!("{i}{body}"),
            vec![vec!["expiration".into(), (now() + 600).to_string()]],
        );
        write(&mut writer, json!(["EVENT", event])).await;
        let ok = receive(&mut writer).await;
        assert_eq!(ok[1], event.id.to_hex());
        assert_eq!(ok[2], true);
        let frame = receive(&mut fast).await;
        assert_eq!(frame[1], "live");
        assert_eq!(frame[2]["id"], event.id.to_hex());
    }
    let _returned = tokio::time::timeout(Duration::from_secs(8), slots.acquire())
        .await
        .expect("stalled writer kept its slot")
        .unwrap();
    // Both active sockets must still work after the third one closes.
    let last = note(&m.device, 1460, now(), 21);
    write(&mut writer, json!(["EVENT", last])).await;
    assert_eq!(receive(&mut writer).await[2], true);
    assert_eq!(receive(&mut fast).await[2]["id"], last.id.to_hex());
    drop(slow);
}

#[tokio::test]
async fn refused_closing_pair_leaves_no_history_or_live_event_and_can_be_retried() {
    let m = Member::new().await;
    let mut client = m.connect().await;
    write(&mut client, json!(["REQ", "live", {}])).await;
    assert_eq!(receive(&mut client).await[0], "EOSE");
    let first = note(&m.inviter, 1462, now(), 1);
    let second = note(&m.inviter, 1461, now(), 2);
    let expired = signed(
        &m.inviter,
        1461,
        "expired",
        vec![vec!["expiration".into(), (now() - 1).to_string()]],
    );
    let pair = |end: &Event| json!({"v":1,"op":"publish","room":m.room,"events":[first,end]});
    assert_eq!(command(&m.node, pair(&expired)).await["ok"], false);
    let mut reader = m.connect().await;
    write(&mut reader, json!(["REQ", "history", {}])).await;
    assert_eq!(receive(&mut reader).await[0], "EOSE");
    write(&mut client, json!(["REQ","marker",{"limit":0,"kinds":[1]}])).await;
    assert_eq!(receive(&mut client).await, json!(["EOSE", "marker"]));
    for _ in 0..2 {
        assert_eq!(
            command(&m.node, pair(&second)).await["result"]["accepted"],
            json!([first.id.to_hex(), second.id.to_hex()])
        );
    }
    for event in [first, second] {
        let msg = receive(&mut client).await;
        assert_eq!(msg[1], "live");
        assert_eq!(msg[2]["id"], event.id.to_hex());
    }
    write(&mut client, json!(["REQ","marker",{"limit":0}])).await;
    assert_eq!(receive(&mut client).await, json!(["EOSE", "marker"]));
}

#[tokio::test]
async fn private_status_counts_writes_catches_up_and_omits_identifiers() {
    let m = Member::new().await;
    let mut client = m.connect().await;
    let event = note(&m.device, 1460, now(), 3);
    for _ in 0..2 {
        write(&mut client, json!(["EVENT", event])).await;
        assert_eq!(receive(&mut client).await[2], true);
    }
    write(&mut client, json!(["REQ", "private-subscription", {}])).await;
    assert_eq!(receive(&mut client).await[0], "EVENT");
    assert_eq!(receive(&mut client).await[0], "EOSE");
    let mut writer = m.connect().await;
    write(
        &mut writer,
        json!(["EVENT", note(&m.device, 1460, now(), 4)]),
    )
    .await;
    assert_eq!(receive(&mut writer).await[2], true);
    assert_eq!(receive(&mut client).await[0], "EVENT");
    let mut invalid = event.clone();
    invalid.content = "invalid signature".into();
    write(&mut writer, json!(["EVENT", invalid])).await;
    assert_eq!(receive(&mut writer).await[2], false);
    let bad = command(&m.node, json!({"v":1,"op":"sync","rooms":[],"grants":[
        {"room":m.room,"device":m.device.public_key().to_hex(),"read":true,"write":true,"expires":now()+60}
    ]})).await;
    assert_eq!(bad["ok"], false);
    let status = command(&m.node, json!({"v":1,"op":"status"})).await;
    let text = status.to_string();
    for secret in [
        &m.room,
        &m.device.public_key().to_hex(),
        &m.inviter.public_key().to_hex(),
        &event.id.to_hex(),
        "private-subscription",
        "127.0.0.1",
        "sqlite",
        "note 3",
    ] {
        assert!(!text.contains(secret));
    }
    let metrics = &status["result"]["metrics"];
    assert_eq!(metrics["activeConnections"], 2);
    assert_eq!(metrics["eventsReceived"], 4);
    assert_eq!(metrics["eventsStored"], 2);
    assert_eq!(metrics["duplicates"], 1);
    assert_eq!(metrics["eventsDelivered"], 2);
    assert_eq!(metrics["refusals"]["event"], 1);
    assert_eq!(metrics["writeLatencyUs"]["samples"], 3);
    assert_eq!(metrics["leaseRenewals"], 1);
    assert_eq!(metrics["leaseRefusals"], 1);
    assert!(metrics["databaseBytes"].as_u64().unwrap() > 0);
    assert!(metrics["walBytes"].is_u64());
    assert!(metrics["leaseRemainingMs"].as_u64().unwrap() > 0);
}
