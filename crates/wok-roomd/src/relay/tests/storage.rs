use super::*;

fn note(keys: &Keys, text: &str) -> Event {
    event(
        keys,
        1460,
        text,
        vec![vec!["expiration".into(), (NOW + 600).to_string()]],
    )
}

#[test]
fn omission_keeps_a_full_rooms_charge_until_its_expiry_even_after_restart() {
    let [a, b] = ["01".repeat(32), "02".repeat(32)];
    let (inviter, member, asker) = (Keys::generate(), Keys::generate(), Keys::generate());
    let request = message(&asker, 1059, Some(inviter.public_key().to_hex()));
    let first = note(&member, "a");
    let later = |text| {
        event(
            &member,
            1460,
            text,
            vec![vec!["expiration".into(), (NOW + 900).to_string()]],
        )
    };
    let second = later("b");
    let extra = later("c");
    // Calculate exact byte boundaries outside the room admission code.
    let charge = |visibility, note: &Event| {
        let dir = TempDir::new().unwrap();
        let db = SqliteEventStore::open_with_options(
            &dir.path().join("measure.sqlite"),
            8_000_000,
            0,
            StoreOptions::small_node(),
        )
        .unwrap();
        db.put(visibility, note, NOW).unwrap();
        db.logical_bytes().unwrap()
    };
    let unit = charge(Visibility::Sheltered, &first);
    let share = charge(Visibility::Public, &request) + unit;
    let maximum = share + unit;
    let limited: RoomSpec = serde_json::from_value(json!({
        "room":a, "inviter":inviter.public_key().to_hex(), "maxBytes":share
    }))
    .unwrap();
    let other = spec(&b, &inviter);
    let dir = TempDir::new().unwrap();
    let mut relay = RoomRelay::open(dir.path(), maximum, 0, 2).unwrap();
    relay
        .synchronise(
            vec![limited, other.clone()],
            vec![grant(&a, &member), grant(&b, &member)],
            NOW,
        )
        .unwrap();
    let ask = auth(&relay, &a, &asker, "ask").unwrap();
    let one = auth(&relay, &a, &member, "room").unwrap();
    let two = auth(&relay, &b, &member, "room").unwrap();
    let write = |relay: &RoomRelay, access: &Access, note: &Event| {
        relay.publish_member(access, note, || NOW, |_| {})
    };
    assert_eq!(
        relay.publish(&ask, &request, NOW).unwrap().0,
        PutOutcome::Stored
    );
    assert_eq!(write(&relay, &one, &first).unwrap(), PutOutcome::Stored);
    assert_eq!(relay.stores.used().unwrap(), share);
    assert!(matches!(
        write(&relay, &one, &extra),
        Err(RoomError::Store(EventStoreError::Full))
    ));
    assert_eq!(write(&relay, &two, &second).unwrap(), PutOutcome::Stored);
    assert_eq!(write(&relay, &one, &first).unwrap(), PutOutcome::Duplicate);
    assert_eq!(
        relay.publish(&ask, &request, NOW).unwrap().0,
        PutOutcome::Duplicate
    );
    assert_eq!(relay.stores.used().unwrap(), maximum);
    relay
        .synchronise(vec![other.clone()], vec![grant(&b, &member)], NOW)
        .unwrap();
    assert!(matches!(
        write(&relay, &two, &extra),
        Err(RoomError::Store(EventStoreError::Full))
    ));
    drop(relay);
    let mut relay = RoomRelay::open(dir.path(), maximum, 0, 2).unwrap();
    relay
        .synchronise(vec![other], vec![grant(&b, &member)], NOW)
        .unwrap();
    assert_eq!(relay.stores.used().unwrap(), maximum);
    assert!(matches!(
        write(&relay, &two, &extra),
        Err(RoomError::Store(EventStoreError::Full))
    ));
    relay.expire(NOW + 601).unwrap();
    assert_eq!(relay.stores.used().unwrap(), unit);
    relay
        .publish_member(&two, &extra, || NOW + 601, |_| {})
        .unwrap();
    assert_eq!(relay.stores.used().unwrap(), 2 * unit);
}

#[test]
fn ready_writes_share_commits_in_fifo_order_and_get_individual_answers() {
    let dir = TempDir::new().unwrap();
    let mut relay = RoomRelay::open(dir.path(), 8_000_000, 0, 1).unwrap();
    let room = "01".repeat(32);
    let device = Keys::generate();
    let mut limited = spec(&room, &device);
    limited.max_bytes = Some(80_000);
    relay
        .synchronise(vec![limited], vec![grant(&room, &device)], NOW)
        .unwrap();
    let access = auth(&relay, &room, &device, "room").unwrap();
    let mut notes = (0..18)
        .map(|n| note(&device, &n.to_string()))
        .collect::<Vec<_>>();
    notes.push(notes[0].clone());
    notes.push(message(&device, 20472, None));
    let large = note(&device, &"x".repeat(100_000));
    notes.push(large.clone());
    let hash = relay.hash(&room);
    let held = relay.stores.hold_writer(&hash);
    let delivered = Mutex::new(Vec::new());
    let write = |event: &Event| {
        relay.publish_member(
            &access,
            event,
            || NOW,
            |live| delivered.lock().unwrap().push(live.event.id),
        )
    };
    let (mut expected, results) = std::thread::scope(|scope| {
        let jobs: Vec<_> = notes
            .iter()
            .map(|event| scope.spawn(|| write(event)))
            .collect();
        let until = Instant::now() + Duration::from_secs(5);
        let queued = loop {
            let ids = relay.stores.queued_ids(&hash);
            if ids.len() == notes.len() || Instant::now() >= until {
                break ids;
            }
            std::thread::yield_now();
        };
        drop(held);
        (
            queued,
            jobs.into_iter()
                .map(|job| job.join().unwrap())
                .collect::<Vec<_>>(),
        )
    });
    assert_eq!(expected.len(), notes.len());
    let mut seen = std::collections::HashSet::new();
    expected.retain(|id| id != &large.id && seen.insert(*id));
    assert_eq!(*delivered.lock().unwrap(), expected);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Ok(PutOutcome::Stored)))
            .count(),
        18
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Ok(PutOutcome::Duplicate)))
            .count(),
        1
    );
    assert!(matches!(results[19], Ok(PutOutcome::Ephemeral)));
    assert!(matches!(
        results[20],
        Err(RoomError::Store(EventStoreError::Full))
    ));
    assert_eq!(relay.query(&access, json!({}), NOW).unwrap().len(), 18);
    assert_eq!(relay.stores.get(&hash).unwrap().commits(), 2);
    let metrics = relay.storage_metrics().unwrap();
    assert_eq!(metrics["queue"]["samples"], notes.len());
    assert_eq!(metrics["commit"]["samples"], 2);
    assert_eq!(metrics["peakBatchEvents"], 16);
    assert_eq!(metrics["pendingMemberWrites"], 0);
}

#[test]
fn each_queued_write_keeps_its_own_grant_and_expiry() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let dir = TempDir::new().unwrap();
    let mut relay = RoomRelay::open(dir.path(), 8_000_000, 0, 1).unwrap();
    let room = "01".repeat(32);
    let a = Keys::generate();
    let b = Keys::generate();
    let mut short = grant(&room, &a);
    short.expires = NOW + 1;
    relay
        .synchronise(vec![spec(&room, &b)], vec![short, grant(&room, &b)], NOW)
        .unwrap();
    let first = auth(&relay, &room, &a, "room").unwrap();
    let second = auth(&relay, &room, &b, "room").unwrap();
    let grant_expires = note(&b, "first");
    let event_expires = event(
        &b,
        1460,
        "second",
        vec![vec!["expiration".into(), (NOW + 1).to_string()]],
    );
    let valid = note(&b, "third");
    let time = AtomicU64::new(NOW);
    let hash = relay.hash(&room);
    let held = relay.stores.hold_writer(&hash);
    let delivered = Mutex::new(Vec::new());
    let write = |access: &Access, event: &Event| {
        relay.publish_member(
            access,
            event,
            || time.load(Ordering::SeqCst),
            |live| delivered.lock().unwrap().push(live.event.id),
        )
    };
    let results = std::thread::scope(|scope| {
        let a = scope.spawn(|| write(&first, &grant_expires));
        let b = scope.spawn(|| write(&second, &event_expires));
        let c = scope.spawn(|| write(&second, &valid));
        let until = Instant::now() + Duration::from_secs(5);
        while relay.stores.queued_ids(&hash).len() < 3 && Instant::now() < until {
            std::thread::yield_now();
        }
        time.store(NOW + 1, Ordering::SeqCst);
        drop(held);
        [a.join().unwrap(), b.join().unwrap(), c.join().unwrap()]
    });
    assert_eq!(relay.storage_metrics().unwrap()["queue"]["samples"], 3);
    assert!(matches!(results[0], Err(RoomError::Expired)));
    assert!(matches!(results[1], Err(RoomError::Invalid)));
    assert!(matches!(results[2], Ok(PutOutcome::Stored)));
    assert_eq!(*delivered.lock().unwrap(), [valid.id]);
    assert_eq!(
        relay.query(&second, json!({}), NOW + 1).unwrap(),
        vec![valid]
    );
}

#[test]
fn both_doors_and_closing_pairs_share_one_room_ceiling_across_restart() {
    let dir = TempDir::new().unwrap();
    let mut relay = RoomRelay::open(dir.path(), 8_000_000, 0, 2).unwrap();
    let device = Keys::generate();
    let [a, b] = ["01".repeat(32), "02".repeat(32)];
    let rooms = [spec(&a, &device), spec(&b, &device)];
    let grants = vec![grant(&a, &device), grant(&b, &device)];
    relay
        .synchronise(rooms.to_vec(), grants.clone(), NOW)
        .unwrap();
    let first = auth(&relay, &a, &device, "room").unwrap();
    let second = auth(&relay, &b, &device, "room").unwrap();
    let event_a = message(&device, 1460, None);
    relay.publish(&first, &event_a, NOW).unwrap();
    let charge = relay.stores.used().unwrap();
    relay.expire(NOW + 601).unwrap();
    assert!(charge > 0);
    let mut limited = rooms.map(|mut room| {
        room.max_bytes = Some(charge);
        room
    });
    relay.max_bytes = 2 * charge;
    relay
        .synchronise(limited.to_vec(), grants.clone(), NOW)
        .unwrap();
    let close = [message(&device, 1461, None), message(&device, 1462, None)];
    assert!(matches!(
        relay.publish_closing_events(&a, &close, NOW),
        Err(RoomError::Store(EventStoreError::Full))
    ));
    assert_eq!(relay.stores.used().unwrap(), 0);
    relay
        .publish_member(&first, &event_a, || NOW, |_| {})
        .unwrap();
    let asker = Keys::generate();
    let ask = auth(&relay, &a, &asker, "ask").unwrap();
    let request = message(&asker, 1059, Some(device.public_key().to_hex()));
    assert!(matches!(
        relay.publish(&ask, &request, NOW),
        Err(RoomError::Store(EventStoreError::Full))
    ));
    assert!(relay.asks.is_empty());
    assert!(matches!(
        relay.publish_member(&first, &note(&device, "next"), || NOW, |_| panic!()),
        Err(RoomError::Store(EventStoreError::Full))
    ));
    // The first room could not spend B's share.
    relay
        .publish_member(&second, &event_a, || NOW, |_| {})
        .unwrap();
    assert_eq!(relay.stores.used().unwrap(), 2 * charge);
    drop(relay);

    let mut relay = RoomRelay::open(dir.path(), 2 * charge, 0, 2).unwrap();
    assert_eq!(relay.stores.used().unwrap(), 2 * charge);
    limited[0].max_bytes = Some(1);
    relay
        .synchronise(vec![limited[0].clone()], vec![grants[0].clone()], NOW)
        .unwrap();
    assert_eq!(relay.storage_metrics().unwrap()["remainingBytes"], 0);
    assert_eq!(
        relay.query(&first, json!({}), NOW).unwrap(),
        vec![event_a.clone()]
    );
    assert!(matches!(
        relay.query(&second, json!({}), NOW),
        Err(RoomError::Removed)
    ));
    for invalid in [0, 2 * charge + 1] {
        let mut bad = limited[0].clone();
        bad.max_bytes = Some(invalid);
        assert!(matches!(
            relay.synchronise(vec![bad], vec![], NOW),
            Err(RoomError::Invalid)
        ));
    }
    // A smaller limit keeps retained rows and still permits net reclamation.
    let delete = event(
        &device,
        5,
        "",
        vec![
            vec!["expiration".into(), (NOW + 600).to_string()],
            vec!["e".into(), event_a.id.to_hex()],
        ],
    );
    relay
        .publish_member(&first, &delete, || NOW, |_| {})
        .unwrap();
    let used = relay.stores.used().unwrap();
    assert!(used < 2 * charge && used > charge);
    assert_eq!(relay.purge(&b, NOW).unwrap(), 1);
    assert_eq!(relay.stores.used().unwrap(), used - charge);
    assert!(matches!(
        relay.publish(&first, &note(&device, "more"), NOW),
        Err(RoomError::Store(EventStoreError::Full))
    ));
    relay.purge(&a, NOW).unwrap();
    assert_eq!(relay.stores.used().unwrap(), 0);
}

#[test]
fn backlog_gives_other_rooms_a_turn_and_allows_renewal_reads_and_purge() {
    let dir = TempDir::new().unwrap();
    let mut relay = RoomRelay::open(dir.path(), 8_000_000, 0, 2).unwrap();
    let device = Keys::generate();
    let mut rooms = ["01".repeat(32), "02".repeat(32)];
    rooms.sort_by_key(|room| relay.hash(room));
    let [a, b] = rooms;
    let specs = vec![spec(&a, &device), spec(&b, &device)];
    let grants = vec![grant(&a, &device), grant(&b, &device)];
    relay
        .synchronise(specs.clone(), grants.clone(), NOW)
        .unwrap();
    let busy = auth(&relay, &a, &device, "room").unwrap();
    let quiet = auth(&relay, &b, &device, "room").unwrap();
    for index in 0..=MAX_EXPIRE_EVENTS {
        relay
            .publish(&busy, &note(&device, &index.to_string()), NOW)
            .unwrap();
    }
    relay.publish(&quiet, &note(&device, "first"), NOW).unwrap();
    let used = |relay: &RoomRelay, room| {
        relay
            .stores
            .get(&relay.hash(room))
            .unwrap()
            .logical_bytes()
            .unwrap()
    };
    let next = NOW + 601;
    assert!(relay.expire_slice(next).unwrap());
    let tail = used(&relay, &a);
    assert!(tail > 0 && used(&relay, &b) > 0);
    relay.synchronise(specs, grants, next).unwrap();
    assert!(relay.query(&busy, json!({}), next).unwrap().is_empty());
    assert!(relay.expire_slice(next).unwrap());
    assert_eq!(used(&relay, &b), 0);
    assert_eq!(relay.stores.used().unwrap(), tail);
    assert_eq!(relay.purge(&a, next).unwrap(), 1);
    assert!(!relay.expire_slice(next).unwrap());
    assert_eq!(relay.stores.used().unwrap(), 0);
    assert!(matches!(
        relay.query(&busy, json!({}), next),
        Err(RoomError::Closed)
    ));
}

#[test]
fn access_deadline_tracks_grant_room_and_lease() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let dir = TempDir::new().unwrap();
    let mut relay = RoomRelay::open(dir.path(), 8_000_000, 0, 1).unwrap();
    let device = Keys::generate();
    let room = "01".repeat(32);
    relay
        .synchronise(vec![spec(&room, &device)], vec![grant(&room, &device)], NOW)
        .unwrap();
    let member = auth(&relay, &room, &device, "room").unwrap();
    let ask = auth(&relay, &room, &device, "ask").unwrap();
    assert_eq!(
        relay.access_deadline(&member, NOW).unwrap(),
        relay.lease.unwrap()
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut spec = spec(&room, &device);
    spec.ends = Some(now + 10);
    let mut grant = grant(&room, &device);
    grant.expires = now + 5;
    relay.synchronise(vec![spec], vec![grant], now).unwrap();
    let member_deadline = relay.access_deadline(&member, now).unwrap();
    let ask_deadline = relay.access_deadline(&ask, now).unwrap();
    assert!(member_deadline < ask_deadline && ask_deadline < relay.lease.unwrap());
    assert!(member_deadline <= Instant::now() + Duration::from_secs(5));
    assert!(matches!(
        relay.access_deadline(&member, now + 5),
        Err(RoomError::Expired)
    ));
    assert!(matches!(
        relay.access_deadline(&ask, now + 10),
        Err(RoomError::Closed)
    ));
}
