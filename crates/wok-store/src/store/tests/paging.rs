use super::*;
use crate::relay::MAX_REQ_REPLY_BYTES;
use serde_json::json;
const ROOM: Visibility = Visibility::Sheltered;

fn walk(db: &SqliteEventStore, filters: &[Filter], now: u64) -> Vec<String> {
    let mut ids = Vec::new();
    let mut cursor = None;
    loop {
        let page = db
            .history_page(ROOM, filters, now, cursor.as_ref(), 77)
            .unwrap();
        assert!(page.events.len() <= 128);
        assert!(
            page.events.iter().map(|e| e.json.len() + 77).sum::<usize>() <= MAX_REQ_REPLY_BYTES
        );
        if page.next.is_some() {
            assert!(!page.events.is_empty());
        }
        ids.extend(page.events.into_iter().map(|e| e.id));
        cursor = page.next;
        if cursor.is_none() {
            return ids;
        }
        assert!(ids.len() < 2048);
    }
}

#[test]
fn ordered_union_does_not_step_past_a_shorter_branch() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let keys = Keys::generate();
    let mut expected = Vec::new();
    let limited: Filter = serde_json::from_value(json!({"kinds":[1,7],"limit":31})).unwrap();
    let all = Filter::new();
    for count in [0, 1, 127, 128, 129, 1025] {
        for n in expected.len()..count {
            let e = event(&keys, [1, 7, 1460][n % 3], NOW, &n.to_string(), &[]);
            db.put(ROOM, &e, NOW).unwrap();
            expected.push(e.id.to_hex());
        }
        expected.sort();
        assert_eq!(walk(&db, std::slice::from_ref(&all), NOW), expected);
        assert_eq!(walk(&db, &[limited.clone(), all.clone()], NOW), expected);
        assert_eq!(walk(&db, &[all.clone(), limited.clone()], NOW), expected);
        let page = db
            .history_page(ROOM, std::slice::from_ref(&all), NOW, None, 0)
            .unwrap();
        assert_eq!(page.events.len(), count.min(128));
        assert_eq!(page.next.is_some(), count > 128);
    }
    assert!(walk(&db, &[Filter::new().limit(0)], NOW).is_empty());
}

#[test]
fn byte_truncation_restarts_with_the_first_omitted_body() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let keys = Keys::generate();
    let mut expected = Vec::new();
    for n in 0..14 {
        let e = event(&keys, 1, NOW, &format!("{n}{}", "x".repeat(200_000)), &[]);
        db.put(ROOM, &e, NOW).unwrap();
        expected.push(e.id.to_hex());
    }
    expected.sort();
    let first = db
        .history_page(ROOM, &[Filter::new()], NOW, None, 77)
        .unwrap();
    assert_eq!(first.events.len(), 10);
    assert!(first.next.is_some());
    assert_eq!(walk(&db, &[Filter::new()], NOW), expected);
}

#[test]
fn subsequent_pages_use_current_rows_and_reconciliation_catches_newer_replacements() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("events.sqlite");
    let db = store(&tmp);
    let keys = Keys::generate();
    let f = Filter::new().limit(1);
    let make = |kind, ago, text, tags: &[Vec<String>]| event(&keys, kind, NOW - ago, text, tags);
    let top = make(1, 5, "top", &[]);
    let old = make(10001, 10, "old", &[]);
    let expiring = make(1, 11, "short", &[tag("expiration", NOW + 1)]);
    let target = make(1, 12, "gone", &[]);
    for e in [&top, &old, &expiring, &target] {
        db.put(ROOM, e, NOW).unwrap();
    }
    let first = db
        .history_page(ROOM, std::slice::from_ref(&f), NOW, None, 0)
        .unwrap();
    assert_eq!(first.events[0].id, top.id.to_hex());
    let late = make(1, 15, "late", &[]);
    let replacement = make(10001, 4, "replacement", &[]);
    let delete = make(5, 2, "", &[tag("e", target.id.to_hex())]);
    for e in [&late, &replacement, &delete] {
        db.put(ROOM, e, NOW).unwrap();
    }
    let rest = db
        .history_page(
            ROOM,
            std::slice::from_ref(&f),
            NOW + 1,
            first.next.as_ref(),
            0,
        )
        .unwrap();
    assert!(rest.next.is_none());
    assert_eq!(rest.events[0].id, late.id.to_hex());
    drop(db);
    let reopened = SqliteEventStore::open(&path, 10_000_000).unwrap();
    assert_eq!(
        walk(&reopened, &[f], NOW + 1),
        [delete, replacement, top, late].map(|e| e.id.to_hex())
    );
}

#[test]
fn keeper_walk_merges_129_local_receipts_with_sheltered_events_only() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let keys = Keys::generate();
    let recipient = keys.public_key();
    let limits = Allowance {
        items: 256,
        bytes: 1_000_000,
    };
    let mut expected = Vec::new();
    let mut regular = Vec::new();
    for n in 0..160 {
        let e = event(
            &keys,
            1059,
            NOW,
            &n.to_string(),
            &[tag("p", recipient.to_hex())],
        );
        expected.push(e.id.to_hex());
        if n < 129 {
            db.deposit(Deposit {
                actor: &recipient,
                recipient: &recipient,
                event: &e,
                now: NOW,
                grant_id: [1; 16],
                limits: InboxLimits {
                    ttl: 120,
                    max_age: 60,
                    future_skew: 5,
                    window: 30,
                    per_window: limits,
                    per_grant: limits,
                    per_actor: limits,
                    per_recipient: limits,
                    total: limits,
                },
            })
            .unwrap();
        } else {
            regular.push(e.id.to_hex());
            db.put(ROOM, &e, NOW).unwrap();
        }
    }
    expected.sort();
    regular.sort();
    let filter: Filter =
        serde_json::from_value(json!({"kinds":[1059],"#p":[recipient.to_hex()]})).unwrap();
    let page = InboxPage {
        kind: 1059,
        since: 0,
        until: NOW,
        limit: 128,
    };
    let first = db
        .history(&recipient, page, &filter, NOW, None, 10)
        .unwrap();
    let next = db
        .history(
            &recipient,
            page,
            &filter,
            NOW,
            Some(first.next.as_ref().unwrap()),
            10,
        )
        .unwrap();
    assert_eq!(first.events.len(), 128);
    assert!(next.next.is_none());
    assert_eq!(
        first
            .events
            .into_iter()
            .chain(next.events)
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(walk(&db, std::slice::from_ref(&filter), NOW), regular);
    assert_eq!(
        db.history(&recipient, page, &filter, NOW + 120, None, 10)
            .unwrap()
            .events
            .len(),
        regular.len()
    );
}

#[test]
fn interrupted_inbox_creation_rolls_back_and_can_restart_on_versions_four_and_five() {
    for version in [4, 5] {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("events.sqlite");
        let db = store(&tmp);
        let item = event(&Keys::generate(), 1460, NOW, "retained", &[]);
        db.put(ROOM, &item, NOW).unwrap();
        let charge = db.logical_bytes().unwrap();
        drop(db);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("DROP TABLE local_receipts").unwrap();
            if version == 4 {
                conn.execute_batch("DROP INDEX events_kind").unwrap();
            }
            conn.pragma_update(None, "user_version", version).unwrap();
            // Lose the connection at the last possible point before COMMIT.
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            conn.execute_batch(inbox::SCHEMA).unwrap();
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .unwrap();
        }
        {
            let conn = Connection::open(&path).unwrap();
            assert_eq!(
                conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                version
            );
            assert!(
                !conn
                    .prepare("SELECT 1 FROM sqlite_schema WHERE name='local_receipts'")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
        }
        let db = store(&tmp);
        assert_eq!(db.logical_bytes().unwrap(), charge);
        assert_eq!(
            walk(&db, &[Filter::new().kind(Kind::from(1460u16))], NOW),
            [item.id.to_hex()]
        );
        assert!(verify_snapshot_accounting(&db.lock().unwrap()).unwrap());
    }
}
