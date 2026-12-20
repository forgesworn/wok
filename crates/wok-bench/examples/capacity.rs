//! Store-only capacity runs. Use the same release binary, corpus directory
//! and profile across runs. Each line of stdout is a JSON object. Timings
//! include the public store call and collecting IDs, never the oracle.
//!
//!   cargo build --release --locked -p wok-bench --example capacity
//!   target/release/examples/capacity seed /tmp/fresh-corpus
//!   target/release/examples/capacity kinds /tmp/fresh-corpus room
//!   target/release/examples/capacity inbox room
//!
//! Repeat with phone and server. Only use disposable benchmark data.
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

use nostr::event::{Event, EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::filter::{Filter, MatchEventOptions};
use nostr::key::Keys;
use nostr::types::Timestamp;
use serde_json::json;
use tempfile::TempDir;
use wok_store::{
    Allowance, Deposit, EventStore, EventStoreError, InboxLimits, LocalInbox, MAX_QUERY_EVENTS,
    PreparedPut, PutOutcome, SqliteEventStore, StoreOptions, Visibility,
};

const NOW: u64 = 1_900_000_000;
const START: u64 = NOW - 10_000;
const SCOPE: Visibility = Visibility::Sheltered;
const SIZES: [usize; 3] = [1024, 16_384, 65_536];
const MAX_BYTES: u64 = 512 * 1024 * 1024;

fn open(path: &Path, profile: &str) -> SqliteEventStore {
    let options = match profile {
        "server" => StoreOptions::server(),
        "phone" => StoreOptions::phone(),
        // Spell out the room settings to support building the same workload
        // on releases predating StoreOptions::small_node.
        "room" => StoreOptions {
            writer_cache_kib: 64,
            reader_cache_kib: 64,
            checkpoint_cache_kib: 64,
            mmap_bytes: 0,
            reader_mmap_bytes: 0,
            background_checkpoint: false,
            warm: false,
            ..StoreOptions::phone()
        },
        _ => panic!("profile must be room, phone or server"),
    };
    SqliteEventStore::open_with_options(path, MAX_BYTES, 0, options).unwrap()
}

fn keys(i: usize) -> Keys {
    Keys::parse(&format!("{:064x}", i + 1)).unwrap()
}

fn build(i: usize, keys: &[Keys]) -> Event {
    let kind: u16 = match i {
        0 | 2 => 1461,
        1 => 1462,
        _ if (i - 3).is_multiple_of(5) => 7,
        _ => 1460,
    };
    let mut builder = EventBuilder::new(Kind::from(kind), format!("message {i}"))
        .custom_created_at(Timestamp::from_secs(START + i as u64 / 8))
        .tag(Tag::parse(["d", "room"]).unwrap());
    if i == 2 || i.is_multiple_of(41) && i > 2 {
        builder = builder.tag(Tag::parse(["expiration", &(NOW + 1).to_string()]).unwrap());
    }
    builder.finalize(&keys[i % keys.len()]).unwrap()
}

// Every supplied Filter is matched against the original signed events in
// Rust. Apply each limit before deduplication, then cap the ordered union.
fn reference(events: &[Event], filters: &[Filter], now: u64) -> Vec<String> {
    let mut hits = BTreeSet::new();
    for filter in filters {
        let mut matches = events
            .iter()
            .filter(|event| {
                filter.match_event(event, MatchEventOptions::default())
                    && !event.tags.iter().any(|tag| {
                        let fields = tag.as_slice();
                        fields.first().is_some_and(|v| v == "expiration")
                            && fields[1].parse::<u64>().unwrap() <= now
                    })
            })
            .map(|e| (Reverse(e.created_at), e.id))
            .collect::<Vec<_>>();
        matches.sort_unstable();
        hits.extend(
            matches.into_iter().take(
                filter
                    .limit
                    .unwrap_or(MAX_QUERY_EVENTS)
                    .min(MAX_QUERY_EVENTS),
            ),
        );
    }
    hits.into_iter()
        .take(MAX_QUERY_EVENTS)
        .map(|(_, id)| id.to_hex())
        .collect()
}

type Case = (String, u64, Vec<Filter>, Vec<String>);

fn cases(events: &[Event]) -> Vec<Case> {
    let common = json!({"kinds":[1460,7],"limit":128});
    let rare = json!({"kinds":[1461,1462],"limit":128});
    let queries = [
        ("rare", NOW, json!([rare])),
        ("common", NOW, json!([common])),
        ("absent", NOW, json!([{"kinds":[1463,1464],"limit":128}])),
        ("mixed", NOW, json!([{"kinds":[1460,1461],"limit":128}])),
        (
            "window",
            NOW,
            json!([{"kinds":[1460,7],"since": START+19, "until": START+32,"limit":32}]),
        ),
        ("expired", NOW + 1, json!([rare])),
        (
            "same-second",
            NOW,
            json!([{"kinds":[1461,1462],"until":START,"limit":1}]),
        ),
        ("zero", NOW, json!([{"kinds":[1461,1462],"limit":0}])),
        ("clamped", NOW + 1, json!([{"kinds":[1460,7],"limit":256}])),
        (
            "ids",
            NOW,
            json!([{"ids":[events[1].id,events[3].id],"kinds":[7,1462]}]),
        ),
        (
            "author",
            NOW,
            json!([{"authors":[events[7].pubkey],"kinds":[7,1460],"limit":16}]),
        ),
        (
            "tag",
            NOW + 1,
            json!([{"#d":["room"],"kinds":[1460,7],"limit":16}]),
        ),
        (
            "overlap",
            NOW,
            json!([{"kinds":[7,1460],"limit":8},{"kinds":[1460],"limit":16}]),
        ),
    ];
    queries
        .into_iter()
        .map(|(name, now, raw)| {
            let filters: Vec<Filter> = serde_json::from_value(raw).unwrap();
            let ids = reference(events, &filters, now);
            (name.into(), now, filters, ids)
        })
        .collect()
}

fn seed(root: &Path) {
    fs::create_dir(root).expect("supply a new, disposable directory");
    let keys: Vec<_> = (0..16).map(keys).collect();
    for size in SIZES {
        let events: Vec<_> = (0..size).map(|i| build(i, &keys)).collect();
        let path = root.join(format!("{size}.sqlite"));
        let store = open(&path, "server");
        for chunk in events.chunks(64) {
            let mut pending: Vec<_> = chunk.iter().collect();
            while !pending.is_empty() {
                let batch: Vec<_> = pending
                    .iter()
                    .map(|&e| PreparedPut::new(SCOPE, e.clone(), NOW, false).unwrap())
                    .collect();
                let results = store.put_prepared_batch(&batch);
                assert_eq!(results.len(), batch.len());
                pending = pending
                    .into_iter()
                    .zip(results)
                    .filter_map(|(event, result)| match result {
                        Ok(PutOutcome::Stored) => None,
                        Err(EventStoreError::Deferred) => Some(event),
                        other => panic!("seed failed {other:?}"),
                    })
                    .collect();
                assert!(pending.len() < batch.len());
            }
        }
        let logical = store.logical_bytes().unwrap();
        drop(store);
        let cases = cases(&events);
        assert_eq!(cases[0].3.len(), 3);
        assert_eq!(cases[2].3.len(), 0);
        fs::write(
            root.join(format!("{size}.json")),
            serde_json::to_vec(&cases).unwrap(),
        )
        .unwrap();
        println!(
            "{}",
            json!({"rows":size, "logical":logical, "disk":path.metadata().unwrap().len(),
            "matches": cases.iter().map(|(name,_,_,ids)| (name, ids.len())).collect::<Vec<_>>()})
        );
    }
}

fn record(profile: &str, rows: usize, case: &str, samples: &[u64]) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let percentile = |p: usize| sorted[(samples.len() * p).div_ceil(100) - 1];
    println!(
        "{}",
        json!({"profile":profile, "rows":rows, "case":case,
        "p50_ns":percentile(50), "p99_ns":percentile(99), "ns":samples})
    );
}

fn query(store: &SqliteEventStore, (case, now, filters, expected): &Case) -> u64 {
    let mut ids = Vec::with_capacity(MAX_QUERY_EVENTS);
    let start = Instant::now();
    store
        .query_stored_any_each(SCOPE, filters, *now, &mut |e| {
            ids.push(e.id);
            true
        })
        .unwrap();
    let ns = start.elapsed().as_nanos() as u64;
    assert_eq!(&ids, expected, "{case}");
    ns
}

fn kinds(root: &Path, profile: &str) {
    for size in SIZES {
        let cases: Vec<Case> =
            serde_json::from_slice(&fs::read(root.join(format!("{size}.json"))).unwrap()).unwrap();
        let store = open(&root.join(format!("{size}.sqlite")), profile);
        // Alternate identically shaped filters on one store before timing.
        for _ in 0..4 {
            for case in &cases {
                query(&store, case);
            }
        }
        for case in &cases {
            // Warm both readers again. A full scan on the preceding case
            // would otherwise evict every page of a small reader cache.
            for _ in 0..6 {
                query(&store, case);
            }
            let count = match case.0.as_str() {
                "common" | "mixed" => 1000,
                "rare" | "absent" => 48,
                "expired" => 4,
                _ => 128,
            };
            let samples: Vec<_> = (0..count).map(|_| query(&store, case)).collect();
            record(profile, size, &case.0, &samples);
        }
    }
}

const fn cap(items: u64, kib: u64) -> Allowance {
    Allowance {
        items,
        bytes: kib * 1024,
    }
}

const HOST: InboxLimits = InboxLimits {
    ttl: 7 * 86400,
    max_age: 2 * 86400 + 300,
    future_skew: 300,
    window: 3600,
    per_window: cap(8, 256),
    per_grant: cap(32, 1024),
    per_actor: cap(64, 2048),
    per_recipient: cap(256, 8192),
    total: cap(1024, 16384),
};

fn inbox(profile: &str) {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("inbox.sqlite");
    let store = open(&path, profile);
    let key = keys(0);
    let ordinary = |first| {
        let mut timings = Vec::new();
        for i in first..first + 272 {
            let event = EventBuilder::new(Kind::from(1460u16), format!("ordinary {i}"))
                .custom_created_at(Timestamp::from_secs(NOW))
                .finalize(&key)
                .unwrap();
            let start = Instant::now();
            assert_eq!(store.put(SCOPE, &event, NOW).unwrap(), PutOutcome::Stored);
            timings.push(start.elapsed().as_nanos() as u64);
        }
        record(profile, first, "ordinary", &timings[16..]);
    };
    ordinary(0);
    let actors: Vec<_> = (1..=256).map(|i| keys(i).public_key()).collect();
    let recipients: Vec<_> = (257..=264).map(|i| keys(i).public_key()).collect();
    let mut samples = Vec::new();
    for i in 0..2048 {
        let event = EventBuilder::new(Kind::from(1059u16), format!("{i:04} {}", "x".repeat(160)))
            .custom_created_at(Timestamp::from_secs(NOW))
            .finalize(&key)
            .unwrap();
        let request = |limits| Deposit {
            actor: &actors[i / 8],
            recipient: &recipients[i / 256],
            grant_id: ((i / 8) as u128).to_be_bytes(),
            event: &event,
            now: NOW,
            limits,
        };
        if i == 1024 {
            assert!(matches!(
                store.deposit(request(HOST)),
                Err(EventStoreError::Full)
            ));
        }
        let limits = if i < 1024 {
            HOST
        } else {
            InboxLimits {
                total: cap(2048, 16384),
                ..HOST
            }
        };
        let start = Instant::now();
        assert_eq!(store.deposit(request(limits)).unwrap(), PutOutcome::Stored);
        samples.push(start.elapsed().as_nanos() as u64);
        if [64, 256, 1024, 2048].contains(&(i + 1)) {
            record(profile, i + 1, "deposit", &samples[i + 1 - 64..]);
        }
    }
    record(profile, 2048, "all-deposits", &samples);
    ordinary(2048);
    let logical = store.logical_bytes().unwrap();
    let wal = fs::metadata(path.with_extension("sqlite-wal")).map_or(0, |m| m.len());
    drop(store);
    println!(
        "{}",
        json!({"profile":profile,"logical":logical,"wal":wal,"disk":path.metadata().unwrap().len()})
    );
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "seed" => seed(Path::new(path)),
        [cmd, path, profile] if cmd == "kinds" => kinds(Path::new(path), profile),
        [cmd, profile] if cmd == "inbox" => inbox(profile),
        _ => panic!("use seed NEW_DIR, kinds DIR PROFILE or inbox PROFILE"),
    }
}
