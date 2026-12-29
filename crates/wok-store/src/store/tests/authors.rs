//! The author ceiling and the held-back part of the store.
use super::*;
use crate::store::authors::{AuthorKey, Freed, Pass, expiring_sql, total_sql};
use std::collections::{HashMap, VecDeque};

const ROOM: Visibility = Visibility::Sheltered;

/// What `author` is charged for in `scope`, summed with the formulas the
/// charge triggers use rather than the ones the totals are counted with.
fn summed(conn: &Connection, (scope, author): &AuthorKey) -> u64 {
    charge_costs()
        .iter()
        .map(|(table, cost)| {
            let rows = match *table {
                "tags" => "tags AS ROW JOIN events AS e ON e.seq=ROW.seq".to_owned(),
                _ => format!("{table} AS ROW"),
            };
            let of = if *table == "tags" { "e" } else { "ROW" };
            conn.query_row(
                &format!(
                    "SELECT coalesce(sum({cost}),0) FROM {rows} \
                     WHERE {of}.visibility=?1 AND {of}.author=?2"
                ),
                params![scope, author],
                |row| row.get::<_, i64>(0),
            )
            .unwrap() as u64
        })
        .sum()
}

fn held(db: &SqliteEventStore) -> HashMap<AuthorKey, u64> {
    db.lock().unwrap().writer().totals.held().clone()
}

fn key(keys: &Keys) -> AuthorKey {
    (ROOM.key(), *keys.public_key().as_bytes())
}

/// Every total held is what its author's rows add up to. The number held.
fn assert_totals(db: &SqliteEventStore) -> usize {
    let held = held(db);
    let conn = db.lock().unwrap();
    for (author, total) in &held {
        assert_eq!(*total, summed(&conn, author));
    }
    held.len()
}

/// What storing `events` in an empty store charges for them.
fn cost(events: &[&Event]) -> u64 {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    for event in events {
        db.put(ROOM, event, NOW).unwrap();
    }
    usage(&db.lock().unwrap()).unwrap()
}

fn limited(event: &Event, ceiling: u64) -> PreparedPut {
    let mut put = prepared(ROOM, event);
    put.set_author_ceiling(ceiling);
    put
}

fn holding_back(event: &Event, bytes: u64) -> PreparedPut {
    let mut put = prepared(ROOM, event);
    put.set_held_back(bytes);
    put
}

fn put(db: &SqliteEventStore, put: PreparedPut) -> PutResult {
    db.put_prepared_batch(std::slice::from_ref(&put))
        .pop()
        .unwrap()
}

fn stored(result: &PutResult) -> bool {
    matches!(result, Ok(PutOutcome::Stored))
}

fn author_full(result: &PutResult) -> bool {
    matches!(result, Err(EventStoreError::AuthorFull))
}

fn note(keys: &Keys, text: &str) -> Event {
    event(keys, 1, NOW, text, &[])
}

#[test]
fn the_charge_stored_in_every_database_has_not_changed() {
    assert_eq!(
        charge_costs().map(|(table, cost)| format!("{table}: {cost}")),
        [
            "events: length(CAST(ROW.json AS BLOB))+512+CASE WHEN ROW.kind=5 THEN 0 ELSE 1536 END",
            "tags: length(CAST(ROW.value AS BLOB))+160",
            "heads: length(CAST(ROW.coordinate AS BLOB))+256",
            "deleted_ids: 192",
            "deleted_coordinates: length(CAST(ROW.coordinate AS BLOB))+192",
        ]
    );
}

#[test]
fn counting_an_author_reads_no_table_from_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let conn = db.lock().unwrap();
    for sql in total_sql().iter().chain([&expiring_sql()]) {
        let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let steps: Vec<String> = statement
            .query_map(params![0, 0], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(!steps.is_empty(), "{sql}");
        for step in &steps {
            assert!(!step.starts_with("SCAN"), "{sql}: {steps:?}");
            assert!(!step.contains("TEMP B-TREE"), "{sql}: {steps:?}");
        }
    }
}

#[test]
fn events_of_one_batch_share_their_authors_room() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let (author, other) = (Keys::generate(), Keys::generate());
    let (one, two) = (note(&author, "one"), note(&author, "two"));
    let theirs = note(&other, "six");
    let room = cost(&[&one, &two]);
    let short = |event| limited(event, room - 1);
    let results = db.put_prepared_batch(&[short(&one), short(&two), short(&theirs)]);
    assert!(stored(&results[0]), "{results:?}");
    assert!(author_full(&results[1]), "{results:?}");
    assert!(stored(&results[2]), "another author has their own room");
    assert_eq!(assert_totals(&db), 2);
    // One byte more is enough.
    assert!(stored(&put(&db, limited(&two, room))));
    assert_eq!(held(&db)[&key(&author)], room);
}

#[test]
fn an_author_at_their_ceiling_can_repeat_replace_and_delete() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let author = Keys::generate();
    let long = "x".repeat(4000);
    let old = note(&author, &long);
    let list = event(&author, 10_002, NOW, &long, &[]);
    let room = cost(&[&old, &list]);
    for event in [&old, &list] {
        assert!(stored(&put(&db, limited(event, room))));
    }
    assert_eq!(held(&db)[&key(&author)], room);

    let next = note(&author, "next");
    assert!(author_full(&put(&db, limited(&next, room))));
    assert!(matches!(
        put(&db, limited(&old, room)),
        Ok(PutOutcome::Duplicate)
    ));
    let larger = event(&author, 10_002, NOW + 1, &format!("{long}x"), &[]);
    assert!(author_full(&put(&db, limited(&larger, room))));
    let nothing = event(&author, 5, NOW, "", &[tag("e", next.id.to_hex())]);
    assert!(author_full(&put(&db, limited(&nothing, room))));
    assert_eq!(held(&db)[&key(&author)], room, "a refusal changes nothing");

    let shorter = event(&author, 10_002, NOW + 1, &long[..3990], &[]);
    assert!(stored(&put(&db, limited(&shorter, room))));
    let deletion = event(&author, 5, NOW, "", &[tag("e", old.id.to_hex())]);
    assert!(stored(&put(&db, limited(&deletion, room))));
    let after = note(&author, "after");
    assert!(stored(&put(&db, limited(&after, room))));
    assert_eq!(assert_totals(&db), 1);
}

/// The limits may be set on a store that someone has already filled.
#[test]
fn an_author_far_over_their_ceiling_can_still_make_room() {
    let tmp = TempDir::new().unwrap();
    let mut db = store(&tmp);
    let author = Keys::generate();
    let long = "x".repeat(4000);
    let notes: Vec<Event> = (0..6)
        .map(|n| note(&author, &format!("{long}{n}")))
        .collect();
    let list = event(&author, 10_002, NOW, &long, &[]);
    for event in notes.iter().chain([&list]) {
        db.put(ROOM, event, NOW).unwrap();
    }
    let filled = usage(&db.lock().unwrap()).unwrap();
    let ceiling = cost(&[&notes[0]]);
    // The store is past what is held back too, though not full.
    db.set_byte_ceiling(filled + 2 * ceiling);
    let both = |event: &Event| {
        let mut put = limited(event, ceiling);
        put.set_held_back(4 * ceiling);
        put
    };

    let another = note(&author, "another");
    assert!(author_full(&put(&db, both(&another))));
    let shorter = event(&author, 10_002, NOW + 1, "short", &[]);
    assert!(stored(&put(&db, both(&shorter))));
    let mut total = held(&db)[&key(&author)];
    assert!(total < filled);
    for note in &notes[..3] {
        let deletion = event(&author, 5, NOW, "", &[tag("e", note.id.to_hex())]);
        assert!(stored(&put(&db, both(&deletion))));
        let left = held(&db)[&key(&author)];
        assert!(left < total);
        total = left;
    }
    assert!(total > 2 * ceiling, "still well over after every one");
    assert!(author_full(&put(&db, both(&another))));
    assert_eq!(assert_totals(&db), 1);
}

#[test]
fn an_expiry_sweep_frees_its_authors_room_at_once() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let (author, unlimited) = (Keys::generate(), Keys::generate());
    let brief = |keys, text| {
        let tags = [
            tag("expiration", NOW + 60),
            tag("t", "a topic"),
            tag("p", unlimited.public_key().to_hex()),
        ];
        event(keys, 1, NOW, text, &tags)
    };
    let (one, two) = (brief(&author, "one"), brief(&author, "two"));
    // Its head outlives an expired coordinate, and stays charged.
    let place = event(&author, 10_002, NOW, "", &[tag("expiration", NOW + 60)]);
    let room = cost(&[&one, &two, &place]);
    for event in [&one, &two, &place] {
        assert!(stored(&put(&db, limited(event, room))));
    }
    db.put(ROOM, &brief(&unlimited, "theirs"), NOW).unwrap();
    let next = note(&author, "next");
    assert!(author_full(&put(&db, limited(&next, room))));

    // Read inside a sweep, and good only for one that deletes the same.
    {
        let conn = db.lock().unwrap();
        let read = || Freed::read(&conn, NOW as i64 + 60).unwrap();
        assert!(read().checked(&conn, 4).unwrap().is_none());
        conn.execute("DELETE FROM events WHERE id=?", [one.id.as_bytes()])
            .unwrap();
        assert!(read().checked(&conn, 3).unwrap().is_none());
    }
    assert!(stored(&put(&db, limited(&one, u64::MAX))));
    db.lock().unwrap().writer().totals.forget();
    assert!(author_full(&put(&db, limited(&next, room))));

    assert_eq!(db.expire(NOW + 60).unwrap(), 4);
    let left = held(&db)[&key(&author)];
    assert!(left > 0 && left < 512, "only the head is left: {left}");
    assert!(stored(&put(&db, limited(&next, room))));
    assert_eq!(assert_totals(&db), 1);
}

#[test]
fn held_back_room_is_left_for_writes_that_hold_nothing_back() {
    let tmp = TempDir::new().unwrap();
    let mut db = store(&tmp);
    let (one, two) = (Keys::generate(), Keys::generate());
    let (first, second) = (note(&one, "first"), note(&one, "other"));
    let own = note(&two, "their");
    let each = cost(&[&own]);
    db.set_byte_ceiling(2 * each);

    assert!(matches!(
        put(&db, holding_back(&first, each + 1)),
        Err(EventStoreError::HeldBack)
    ));
    assert!(stored(&put(&db, holding_back(&first, each))));
    assert!(matches!(
        put(&db, holding_back(&second, each)),
        Err(EventStoreError::HeldBack)
    ));
    assert!(stored(&put(&db, prepared(ROOM, &own))));
    assert!(matches!(
        put(&db, holding_back(&second, 0)),
        Err(EventStoreError::Full)
    ));
    // Neither limit is in the way of a write that adds nothing.
    assert!(matches!(
        put(&db, holding_back(&first, each)),
        Ok(PutOutcome::Duplicate)
    ));
    let deletion = event(&one, 5, NOW, "", &[tag("e", first.id.to_hex())]);
    assert!(stored(&put(&db, holding_back(&deletion, each))));
    assert!(held(&db).is_empty(), "holding back counts no author");
}

#[test]
fn a_store_that_limits_no_author_holds_no_total() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let (author, other) = (Keys::generate(), Keys::generate());
    db.put(ROOM, &note(&author, "one"), NOW).unwrap();
    db.expire(NOW).unwrap();
    assert!(held(&db).is_empty());
    // Once one is held, a write that carries no ceiling still moves it, and
    // starts no other.
    assert!(stored(&put(&db, limited(&note(&author, "two"), u64::MAX))));
    let batch = [
        prepared(ROOM, &note(&author, "three")),
        PreparedPut::new(ROOM, note(&author, "four"), NOW, true).unwrap(),
        prepared(ROOM, &note(&other, "five")),
        prepared(Visibility::Public, &note(&author, "six")),
    ];
    assert!(db.put_prepared_batch(&batch).iter().all(stored));
    assert_eq!(assert_totals(&db), 1);
    assert!(held(&db).contains_key(&key(&author)));
}

#[test]
fn an_author_is_counted_again_after_a_restart_and_apart_in_each_partition() {
    let tmp = TempDir::new().unwrap();
    let author = Keys::generate();
    let (one, two) = (note(&author, "one"), note(&author, "two"));
    let room = cost(&[&one, &two]) - 1;
    {
        // Before there was a limit.
        let db = store(&tmp);
        db.put(ROOM, &one, NOW).unwrap();
    }
    let db = store(&tmp);
    assert!(author_full(&put(&db, limited(&two, room))));
    let mut public = prepared(Visibility::Public, &two);
    public.set_author_ceiling(room);
    assert!(stored(&put(&db, public)));
    assert_eq!(assert_totals(&db), 2);
}

#[test]
fn totals_are_dropped_by_what_does_not_follow_them() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let author = Keys::generate();
    let kept: Vec<Event> = (0..4).map(|n| note(&author, &format!("{n}"))).collect();
    let count = |event| {
        assert!(stored(&put(&db, limited(event, u64::MAX))));
        assert_eq!(assert_totals(&db), 1);
    };
    count(&kept[0]);
    db.remove(ROOM, &[kept[0].id]).unwrap();
    assert!(held(&db).is_empty());
    count(&kept[1]);
    db.remove_author(ROOM, &author.public_key()).unwrap();
    assert!(held(&db).is_empty());
    count(&kept[2]);
    db.purge_room_database().unwrap();
    assert!(held(&db).is_empty());
    count(&kept[3]);
    assert_eq!(held(&db)[&key(&author)], cost(&[&kept[3]]));

    // A commit that failed may or may not have reached the file.
    let mut guard = db.lock().unwrap();
    let Writer { conn, totals } = guard.writer();
    let again = [limited(&kept[3], u64::MAX)];
    let mut pass = Pass::begin(totals, conn, again.iter()).unwrap();
    pass.changed(&again[0], 7);
    pass.uncertain();
    assert!(totals.is_empty());
    // With no total to go by, a ceiling refuses.
    let tx = conn.transaction().unwrap();
    let more = limited(&note(&author, "more"), u64::MAX);
    assert!(matches!(
        db.apply_one(&tx, &more, None),
        Ok(Err(EventStoreError::AuthorFull))
    ));
}

#[test]
fn the_number_of_authors_held_is_bounded() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let authors: Vec<Keys> = (0..3).map(|_| Keys::generate()).collect();
    let first = note(&authors[0], "first");
    assert!(stored(&put(&db, limited(&first, u64::MAX))));
    for n in 1..4095_u64 {
        let mut author = [0xff; 32];
        author[..8].copy_from_slice(&n.to_be_bytes());
        let mut guard = db.lock().unwrap();
        guard.writer().totals.held().insert((9, author), n);
    }
    assert!(stored(&put(
        &db,
        limited(&note(&authors[1], "one"), u64::MAX)
    )));
    assert_eq!(held(&db).len(), 4096);
    // The next starts the totals again with the authors of its own batch,
    // one of them held until now.
    let batch = [
        limited(&note(&authors[0], "two"), u64::MAX),
        limited(&note(&authors[2], "three"), u64::MAX),
    ];
    assert!(db.put_prepared_batch(&batch).iter().all(stored));
    assert_eq!(assert_totals(&db), 2);
}

#[test]
fn an_atomic_pair_over_its_authors_ceiling_stores_neither() {
    let tmp = TempDir::new().unwrap();
    let db = store(&tmp);
    let author = Keys::generate();
    let (one, two) = (note(&author, "one"), note(&author, "two"));
    let room = cost(&[&one, &two]);
    let pair = |room| [limited(&one, room), limited(&two, room)];
    assert!(matches!(
        db.put_atomic_pair(&pair(room - 1)),
        Err(EventStoreError::AuthorFull)
    ));
    assert_eq!(held(&db)[&key(&author)], 0);
    assert!(db.put_atomic_pair(&pair(room)).is_ok());
    assert_eq!(held(&db)[&key(&author)], room);
    assert_eq!(assert_totals(&db), 1);
}

/// Free space that is ample but for the readings it is told to fall short on.
struct Dial(Mutex<VecDeque<u64>>);

impl FreeSpace for Dial {
    fn available_bytes(&self, _: &Path) -> std::io::Result<u64> {
        Ok(self.0.lock().unwrap().pop_front().unwrap_or(1 << 40))
    }
}

/// The same rolls for the same seed (xorshift).
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}

/// The totals against a fresh sum of the rows after every step of a long mix
/// of what can change them, and of what can undo a change half made.
#[test]
fn totals_stay_what_the_rows_add_up_to() {
    const CEILING: u64 = 60_000;
    let (mut refused, mut short, mut reruns, mut swept) = (0, 0, 0, 0);
    for seed in 1..=4_u64 {
        let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("events.sqlite");
        let dial = Arc::new(Dial(Mutex::new(VecDeque::new())));
        let db = SqliteEventStore::open_with_space(&path, 10_000_000, 1 << 20, dial.clone());
        let db = db.unwrap();
        // The first two always write under the ceiling, the third sometimes,
        // the last never.
        let keys: Vec<Keys> = (0..4).map(|_| Keys::generate()).collect();
        let mut sent: Vec<(usize, Event)> = Vec::new();
        let mut now = NOW;
        for step in 0..120 {
            now += dice.roll(20);
            let mut batch = Vec::new();
            for n in 0..=dice.roll(5) {
                let who = dice.roll(4) as usize;
                let by = &keys[who];
                let text = "é".repeat(dice.roll(2500) as usize);
                let place = tag("d", dice.roll(3));
                let made = match dice.roll(12) {
                    0..=3 => event(by, 1, now, &format!("{seed}{step}{n}{text}"), &[]),
                    4 => event(by, 1, now, &text, &[tag("expiration", now + 40), place]),
                    5 => event(by, 10_002, now, &text, &[tag("expiration", now + 40)]),
                    6 => event(by, 10_002, now, &text, &[]),
                    7 | 8 => event(by, 30_023, now, &text, &[place, tag("t", "é")]),
                    9 if !sent.is_empty() => sent[dice.roll(sent.len() as u64) as usize].1.clone(),
                    _ => {
                        // Someone else's events may be among those named.
                        let mut tags: Vec<_> = (0..3)
                            .filter_map(|_| {
                                let at = dice.roll(sent.len().max(1) as u64) as usize;
                                sent.get(at).map(|(_, e)| tag("e", e.id.to_hex()))
                            })
                            .collect();
                        if dice.roll(3) == 0 {
                            let author = by.public_key().to_hex();
                            tags.push(tag("a", format!("30023:{author}:{}", dice.roll(3))));
                        }
                        event(by, 5, now, "", &tags)
                    }
                };
                let who = keys
                    .iter()
                    .position(|k| k.public_key() == made.pubkey)
                    .unwrap();
                sent.push((who, made.clone()));
                let Ok(mut put) = PreparedPut::new(ROOM, made, now, false) else {
                    continue;
                };
                if who < 2 || (who == 2 && dice.roll(2) == 0) {
                    put.set_author_ceiling(CEILING);
                }
                batch.push(put);
            }
            db.slow.lock().unwrap().clear();
            match dice.roll(12) {
                0 | 1 => {
                    let at = dice.roll(batch.len().max(1) as u64) as usize;
                    if let Some(put) = batch.get(at) {
                        let id = put.event.id.to_hex();
                        db.slow.lock().unwrap().push((id, Slow::AtFirstWrite));
                    }
                }
                2 => db
                    .commit_fault
                    .store(rusqlite::ffi::SQLITE_IOERR, AtomicOrdering::SeqCst),
                3 | 4 => {
                    let mut readings = dial.0.lock().unwrap();
                    readings.extend(vec![1 << 40; dice.roll(7) as usize]);
                    readings.push_back(0);
                }
                _ => {}
            }
            for result in db.put_prepared_batch(&batch) {
                refused += u32::from(author_full(&result));
                short += u32::from(matches!(result, Err(EventStoreError::Full)));
            }
            db.commit_fault.store(0, AtomicOrdering::SeqCst);
            dial.0.lock().unwrap().clear();
            if dice.roll(4) == 0 {
                swept += db.expire(now).unwrap();
            }
            if dice.roll(40) == 0
                && let Some((_, event)) = sent.last()
            {
                db.remove(ROOM, &[event.id]).unwrap();
            }
            assert_totals(&db);
            assert!(!held(&db).contains_key(&key(&keys[3])));
            let conn = db.lock().unwrap();
            for who in &keys[..2] {
                assert!(summed(&conn, &key(who)) <= CEILING);
            }
        }
        reruns += db.reruns.load(AtomicOrdering::SeqCst);
        // Between them the authors account for every byte the store charges.
        let everyone: u64 = {
            let conn = db.lock().unwrap();
            assert!(verify_snapshot_accounting(&conn).unwrap());
            let all = keys.iter().map(|who| summed(&conn, &key(who))).sum();
            assert_eq!(usage(&conn).unwrap(), all);
            all
        };
        drop(db);
        let db = SqliteEventStore::open(&path, 10_000_000).unwrap();
        for who in &keys {
            put(&db, limited(&note(who, "again"), u64::MAX)).unwrap();
        }
        assert_eq!(assert_totals(&db), keys.len());
        assert!(held(&db).values().sum::<u64>() > everyone);
    }
    assert!(refused > 20, "{refused} refused at the ceiling");
    assert!(short > 5, "{short} refused for the disk");
    assert!(reruns > 5, "{reruns} passes run again");
    assert!(swept > 5, "{swept} swept");
}
