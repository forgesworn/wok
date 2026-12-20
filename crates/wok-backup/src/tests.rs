use super::*;
use nostr::{
    event::{Event, EventBuilder, FinalizeEvent, Kind},
    filter::Filter,
    key::Keys,
    types::Timestamp,
};
use tempfile::TempDir;
use wok_store::{
    Allowance, Deposit, EventStore, InboxLimits, InboxPage, LocalInbox, PutOutcome,
    SqliteEventStore, Visibility, export_stored,
};

const NOW: u64 = 1_900_000_000;
const CAPACITY: u64 = 10_000_000;
const WIDE: Allowance = Allowance {
    items: 32,
    bytes: 1024 * 1024,
};

fn fixture() -> (TempDir, PathBuf) {
    let temp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let src = temp.path().join("live");
    fs::create_dir(&src).unwrap();
    write(&src.join(SALT), &[42; 32]).unwrap();
    Connection::open(src.join(CLOSED))
        .unwrap()
        .execute_batch(
            "CREATE TABLE closed(room_hash TEXT PRIMARY KEY, closed_at INTEGER NOT NULL)",
        )
        .unwrap();
    (temp, src.canonicalize().unwrap())
}

fn room(root: &Path, id: &str) -> PathBuf {
    root.join(format!("room-{}.sqlite", id.repeat(32)))
}

fn note(kind: u16) -> Event {
    EventBuilder::new(Kind::from(kind), "synthetic")
        .custom_created_at(Timestamp::from_secs(NOW))
        .finalize(&Keys::generate())
        .unwrap()
}

#[test]
fn wal_readers_keep_the_same_boundary_for_every_room_while_writes_continue() {
    let (tmp, src) = fixture();
    let snap = tmp.path().join("backup");
    let dest = tmp.path().join("restored");
    let a = SqliteEventStore::open(&room(&src, "01"), CAPACITY).unwrap();
    let b = SqliteEventStore::open(&room(&src, "02"), CAPACITY).unwrap();
    let (first, other, later) = (note(1), note(1), note(1));
    let scope = Visibility::Sheltered;
    a.put(scope, &first, NOW).unwrap();
    b.put(scope, &other, NOW).unwrap();
    let wrap = note(1059);
    let actor = Keys::generate().public_key();
    let recipient = Keys::generate().public_key();
    let accepted = a
        .deposit(Deposit {
            actor: &actor,
            recipient: &recipient,
            event: &wrap,
            grant_id: [3; 16],
            now: NOW,
            limits: InboxLimits {
                ttl: 86400,
                max_age: 3600,
                future_skew: 300,
                window: 3600,
                per_window: WIDE,
                per_grant: WIDE,
                per_actor: WIDE,
                per_recipient: WIDE,
                total: WIDE,
            },
        })
        .unwrap();
    assert_eq!(accepted, PutOutcome::Stored);
    let bytes = a.logical_bytes().unwrap();

    let pinned = Snapshot::pin(&src, Relay::Rooms).unwrap();
    assert_eq!(a.put(scope, &later, NOW).unwrap(), PutOutcome::Stored);
    assert_eq!(b.put(scope, &later, NOW).unwrap(), PutOutcome::Stored);
    stage(&src, &snap, |dest| pinned.save(&src, Relay::Rooms, dest)).unwrap();
    restore(Relay::Rooms, &snap, &dest).unwrap();
    assert_eq!(fs::read(dest.join(SALT)).unwrap(), [42; 32]);
    let a = SqliteEventStore::open(&room(&dest, "01"), CAPACITY).unwrap();
    let b = SqliteEventStore::open(&room(&dest, "02"), CAPACITY).unwrap();
    assert_eq!(a.logical_bytes().unwrap(), bytes);
    assert_eq!(a.query(scope, &Filter::new(), NOW).unwrap(), [first]);
    assert_eq!(b.query(scope, &Filter::new(), NOW).unwrap(), [other]);
    let page = InboxPage {
        kind: 1059,
        since: NOW,
        until: NOW,
        limit: 8,
    };
    assert_eq!(a.page(&recipient, page, NOW).unwrap(), [wrap]);
    assert!(a.page(&actor, page, NOW).unwrap().is_empty());
    assert!(a.page(&recipient, page, NOW + 86400).unwrap().is_empty());
    assert_eq!(
        export_stored(&room(&dest, "01"), scope, NOW, |_| Ok(())).unwrap(),
        1
    );
}

#[test]
fn interrupted_write_and_changed_or_incomplete_inventory_do_not_publish() {
    let (tmp, src) = fixture();
    let dest = tmp.path().join("snapshot");
    let failed = stage(&src, &dest, |work| {
        write(&work.join(SALT), b"incomplete")?;
        Err(Error::Invalid)
    });
    assert!(failed.is_err());
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    let pinned = Snapshot::pin(&src, Relay::Rooms).unwrap();
    let added = room(&src, "02");
    drop(SqliteEventStore::open(&added, CAPACITY).unwrap());
    assert!(stage(&src, &dest, |out| pinned.save(&src, Relay::Rooms, out)).is_err());
    assert!(!dest.exists());
    let pinned = Snapshot::pin(&src, Relay::Rooms).unwrap();
    #[cfg(unix)]
    {
        fs::remove_file(&added).unwrap();
        assert!(stage(&src, &dest, |out| pinned.save(&src, Relay::Rooms, out)).is_err());
        assert!(!dest.exists());
    }
    #[cfg(not(unix))]
    drop(pinned);
    write(&room(&src, "03").with_extension("sqlite-wal"), b"orphan").unwrap();
    assert!(backup(Relay::Rooms, &src, &dest).is_err());
    assert!(!dest.exists());
}

#[test]
fn wrong_totals_schema_and_partial_purges_prevent_backup() {
    let (tmp, src) = fixture();
    let dest = tmp.path().join("snapshot");
    let path = room(&src, "01");
    drop(SqliteEventStore::open(&path, CAPACITY).unwrap());
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE usage SET bytes=bytes+1", []).unwrap();
    assert!(backup(Relay::Rooms, &src, &dest).is_err());
    db.execute("UPDATE usage SET bytes=bytes-1", []).unwrap();
    db.pragma_update(None, "user_version", wok_store::SCHEMA_VERSION + 1)
        .unwrap();
    assert!(backup(Relay::Rooms, &src, &dest).is_err());
    db.pragma_update(None, "user_version", wok_store::SCHEMA_VERSION)
        .unwrap();
    let closed = Connection::open(src.join(CLOSED)).unwrap();
    closed
        .execute("INSERT INTO closed VALUES (?,1)", ["01".repeat(32)])
        .unwrap();
    assert!(backup(Relay::Rooms, &src, &dest).is_err());
    assert!(!dest.exists());
    closed.execute("DELETE FROM closed", []).unwrap();
    backup(Relay::Rooms, &src, &dest).unwrap();
}

#[test]
fn distinguish_contention_from_damage_and_leave_abandoned_copies_alone() {
    let (tmp, src) = fixture();
    let dest = tmp.path().join("snapshot");
    let abandoned = tmp
        .path()
        .join(format!(".wok-staging-{}-0", std::process::id()));
    fs::create_dir(&abandoned).unwrap();
    write(&abandoned.join(SALT), b"unfinished").unwrap();
    let lock = Connection::open(src.join(CLOSED)).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(matches!(
        backup(Relay::Rooms, &src, &dest),
        Err(Error::Busy)
    ));
    drop(lock);
    let bad = room(&src, "01");
    write(&bad, b"damaged database").unwrap();
    assert!(matches!(
        backup(Relay::Rooms, &src, &dest),
        Err(Error::Database(_))
    ));
    fs::remove_file(&bad).unwrap();
    assert!(!dest.exists());
    backup(Relay::Rooms, &src, &dest).unwrap();
    assert_eq!(fs::read(abandoned.join(SALT)).unwrap(), b"unfinished");
}

#[test]
fn restore_checks_the_databases_even_when_file_digests_match() {
    let (tmp, src) = fixture();
    let snap = tmp.path().join("snapshot");
    let dest = tmp.path().join("dest");
    drop(SqliteEventStore::open(&room(&src, "01"), CAPACITY).unwrap());
    backup(Relay::Rooms, &src, &snap).unwrap();
    let path = room(&snap, "01");
    let mut manifest: Manifest =
        serde_json::from_slice(&fs::read(snap.join(MANIFEST)).unwrap()).unwrap();
    let mut refresh_digest = || {
        manifest.files.insert(
            path.file_name().unwrap().to_str().unwrap().to_owned(),
            checksum(&path).unwrap(),
        );
        let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        fs::write(snap.join(COMPLETE), hex::encode(Sha256::digest(&bytes))).unwrap();
        fs::write(snap.join(MANIFEST), bytes).unwrap();
    };
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE usage SET bytes=bytes+1", [])
        .unwrap();
    refresh_digest();
    assert!(restore(Relay::Rooms, &snap, &dest).is_err());
    assert!(!dest.exists());
    fs::write(&path, b"broken SQLite store").unwrap();
    refresh_digest();
    assert!(restore(Relay::Rooms, &snap, &dest).is_err());
    assert!(!dest.exists());
}

#[test]
fn reject_incomplete_corrupt_and_unexpected_backups_without_touching_existing_data() {
    let (tmp, src) = fixture();
    let snap = tmp.path().join("snapshot");
    let dest = tmp.path().join("dest");
    backup(Relay::Rooms, &src, &snap).unwrap();
    assert!(backup(Relay::Rooms, &src, &snap).is_err());
    assert!(restore(Relay::Rooms, &snap, &src).is_err());
    assert!(restore(Relay::Group, &snap, &dest).is_err());
    assert!(restore(Relay::Rooms, &snap, &snap.join("inside")).is_err());
    let reject = || {
        assert!(restore(Relay::Rooms, &snap, &dest).is_err());
        assert!(!dest.exists());
    };
    for name in [COMPLETE, MANIFEST, SALT, CLOSED] {
        let path = snap.join(name);
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        reject();
        write(&path, &vec![0; bytes.len()]).unwrap();
        reject();
        fs::write(&path, bytes).unwrap();
    }
    write(&snap.join("closed.sqlite-wal"), b"sidecar").unwrap();
    reject();
    fs::remove_file(snap.join("closed.sqlite-wal")).unwrap();
    restore(Relay::Rooms, &snap, &dest).unwrap();
}

#[cfg(unix)]
#[test]
fn private_output_and_refusal_of_links_and_open_parents() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (tmp, src) = fixture();
    let snap = tmp.path().join("snapshot");
    let dest = tmp.path().join("dest");
    let shared = tmp.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(backup(Relay::Rooms, &src, &shared.join("backup")).is_err());
    symlink(&dest, &snap).unwrap();
    assert!(backup(Relay::Rooms, &src, &snap).is_err());
    fs::remove_file(&snap).unwrap();
    backup(Relay::Rooms, &src, &snap).unwrap();
    let mode = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&snap), 0o700);
    for file in fs::read_dir(&snap).unwrap() {
        assert_eq!(mode(&file.unwrap().path()), 0o600);
    }
    fs::remove_file(snap.join(SALT)).unwrap();
    symlink(src.join(SALT), snap.join(SALT)).unwrap();
    assert!(restore(Relay::Rooms, &snap, &dest).is_err());
    assert!(!dest.exists());
}
