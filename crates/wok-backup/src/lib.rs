//! Local operator backups and offline recovery for both Wok daemons.
//!
//! Only the daemons depend on this crate. The input is a trusted data
//! directory or a trusted backup. The manifest detects accidental damage,
//! it cannot vouch for a backup supplied by somebody else.

use rusqlite::{Connection, ErrorCode, MAIN_DB, OpenFlags, backup::NO_PROGRESS};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

const SALT: &str = "room-salt";
const CLOSED: &str = "closed.sqlite";
const AUTHORITY: &str = "room-authority.sqlite";
const EVENTS: &str = "events.sqlite";
const MANIFEST: &str = "manifest.json";
const COMPLETE: &str = "COMPLETE";
const VERSION: u8 = 1;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const PIN_WAIT: Duration = Duration::from_millis(500);
// Matches the hard limit of wok-roomd, including inactive room stores.
const MAX_ROOMS: usize = 64;

/// Each daemon accepts only its own set of files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Relay {
    #[serde(rename = "wokd")]
    Group,
    #[serde(rename = "wok-roomd")]
    Rooms,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("use a new destination under a private directory outside the source")]
    Destination,
    #[error("incomplete or inconsistent snapshot, unexpected files or incompatible schema")]
    Invalid,
    #[error("source changed or busy, retry the backup")]
    Busy,
    #[error("SQLite could not copy or verify a database")]
    Database(#[source] rusqlite::Error),
    #[error("file operation failed: {0}")]
    File(#[from] io::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            _ => Self::Database(error),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    relay: Relay,
    snapshot_at: u64,
    files: BTreeMap<String, String>,
}

fn regular(path: &Path) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(Error::Invalid);
    }
    Ok(metadata)
}

fn directory(path: &Path) -> Result<PathBuf> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(Error::Invalid);
    }
    Ok(path.canonicalize()?)
}

fn new_file(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = new_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_small(path: &Path, max: u64) -> Result<Vec<u8>> {
    if regular(path)?.len() > max {
        return Err(Error::Invalid);
    }
    Ok(fs::read(path)?)
}

fn checksum(path: &Path) -> Result<String> {
    regular(path)?;
    let mut input = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let size = input.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(hex::encode(hash.finalize()))
}

/// Only the final rename makes a snapshot or restoration visible at its
/// requested name. A crash may leave a private sibling for the operator.
fn stage(source: &Path, target: &Path, fill: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let parent = directory(
        target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if parent.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(Error::Destination);
        }
    }
    let target = parent.join(target.file_name().ok_or(Error::Destination)?);
    if parent.starts_with(source) || target.symlink_metadata().is_ok() {
        return Err(Error::Destination);
    }
    // A fresh process in a container may have the same PID as an interrupted
    // one. Directory creation remains exclusive even if the clock repeats.
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_nanos();
    let work = parent.join(format!(".wok-staging-{}-{stamp}", std::process::id()));
    if work == target {
        return Err(Error::Destination);
    }
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&work)?;
    let publish = || {
        fill(&work)?;
        #[cfg(unix)]
        File::open(&work)?.sync_all()?;
        if target.symlink_metadata().is_ok() {
            return Err(Error::Destination);
        }
        fs::rename(&work, target)?;
        #[cfg(unix)]
        File::open(&parent)?.sync_all()?;
        Ok(())
    };
    let result = publish();
    if result.is_err() {
        let _ = fs::remove_dir_all(&work);
    }
    result
}

fn room_hash(name: &str) -> Option<&str> {
    name.strip_prefix("room-")?
        .strip_suffix(".sqlite")
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// Derive names from the directory, never join a manifest-supplied path.
/// Live trees have locks, sockets and WAL sidecars. Snapshots accept none.
fn inventory(root: &Path, relay: Relay, snapshot: bool) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid)?;
        if snapshot && matches!(name.as_str(), MANIFEST | COMPLETE) {
            continue;
        }
        let expected = match relay {
            Relay::Group => matches!(name.as_str(), AUTHORITY | EVENTS),
            Relay::Rooms => matches!(name.as_str(), CLOSED | SALT) || room_hash(&name).is_some(),
        };
        if expected {
            if !entry.file_type()?.is_file() {
                return Err(Error::Invalid);
            }
            names.push(name);
        } else if snapshot || name.ends_with(".sqlite") {
            return Err(Error::Invalid);
        } else if let Some((main, "wal" | "shm" | "journal")) = name.rsplit_once('-')
            && main.ends_with(".sqlite")
        {
            // A sidecar without a store can be evidence of an interrupted
            // purge or an incomplete copy of a live data directory.
            regular(&root.join(main))?;
            if !entry.file_type()?.is_file() {
                return Err(Error::Invalid);
            }
        }
    }
    let required = match relay {
        Relay::Group => [AUTHORITY, EVENTS],
        Relay::Rooms => [CLOSED, SALT],
    };
    if names.len() > MAX_ROOMS + required.len()
        || !required.iter().all(|n| names.iter().any(|s| s == n))
    {
        return Err(Error::Invalid);
    }
    names.sort_unstable();
    Ok(names)
}

fn open(path: &Path, flags: OpenFlags) -> Result<Connection> {
    regular(path)?;
    let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    db.execute_batch("PRAGMA trusted_schema=OFF")?;
    Ok(db)
}

struct Snapshot {
    databases: Vec<(String, Connection)>,
    salt: Option<[u8; 32]>,
    at: u64,
}

impl Snapshot {
    /// Briefly reserve all writers in filename order, including the room
    /// tombstones first. Pin a separate reader for each at the same boundary.
    /// Release the reservations before doing bulk I/O. In WAL mode the read
    /// transactions continue to see those pages as new writes arrive.
    fn pin(root: &Path, relay: Relay) -> Result<Self> {
        let names = inventory(root, relay, false)?;
        let mut reservations = Vec::new();
        let mut databases = Vec::new();
        let mut salt = None;
        let start = Instant::now();
        for name in &names {
            let path = root.join(name);
            if name == SALT {
                salt = Some(
                    read_small(&path, 32)?
                        .try_into()
                        .map_err(|_| Error::Invalid)?,
                );
                continue;
            }
            let db = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.busy_timeout(PIN_WAIT.saturating_sub(start.elapsed()))?;
            db.execute_batch("BEGIN IMMEDIATE")?;
            reservations.push(db);
            let read = open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            read.busy_timeout(PIN_WAIT.saturating_sub(start.elapsed()))?;
            read.execute_batch("BEGIN")?;
            read.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))?;
            databases.push((name.clone(), read));
        }
        if inventory(root, relay, false)? != names {
            return Err(Error::Busy);
        }
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Invalid)?
            .as_secs();
        drop(reservations);
        // Copy metadata before bulk event data. In rollback mode (notably
        // closed.sqlite) a reader delays writers until its own copy finishes.
        databases.sort_by_key(|(name, _)| !matches!(name.as_str(), CLOSED | AUTHORITY));
        Ok(Self {
            databases,
            salt,
            at,
        })
    }

    fn save(self, root: &Path, relay: Relay, dest: &Path) -> Result<()> {
        if let Some(salt) = self.salt {
            write(&dest.join(SALT), &salt)?;
        }
        for (name, db) in self.databases {
            let path = dest.join(name);
            drop(new_file(&path)?);
            db.backup(MAIN_DB, &path, NO_PROGRESS)?;
            drop(db);
            // Leave a stand-alone file that can be checked without creating
            // WAL sidecars. Wok enables WAL again on opening an event store.
            let copy = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            let mode: String = copy.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
            if mode != "delete" {
                return Err(Error::Invalid);
            }
            drop(copy);
            File::options().write(true).open(&path)?.sync_all()?;
        }
        let names = inventory(dest, relay, true)?;
        if names != inventory(root, relay, false)? {
            return Err(Error::Busy);
        }
        let mut files = BTreeMap::new();
        verify(dest, &names)?;
        for name in names {
            files.insert(name.clone(), checksum(&dest.join(name))?);
        }
        let manifest = Manifest {
            version: VERSION,
            relay,
            snapshot_at: self.at,
            files,
        };
        let manifest = serde_json::to_vec_pretty(&manifest).map_err(|_| Error::Invalid)?;
        write(&dest.join(MANIFEST), &manifest)?;
        write(
            &dest.join(COMPLETE),
            hex::encode(Sha256::digest(&manifest)).as_bytes(),
        )
    }
}

fn verify(root: &Path, names: &[String]) -> Result<()> {
    for name in names {
        let path = root.join(name);
        if name == SALT {
            if regular(&path)?.len() != 32 {
                return Err(Error::Invalid);
            }
            continue;
        }
        let db = open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if integrity != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
            return Err(Error::Invalid);
        }
        let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match name.as_str() {
            AUTHORITY if version == 1 => {
                db.prepare(
                    "SELECT issuer,grant_id,server,room,persona,device,read_kinds,write_kinds,
                            status,active,expires_at,created_at,event_json,high_water
                     FROM room_grants",
                )?;
            }
            CLOSED if version == 0 => {
                // A tombstone beside its own room store indicates an interrupted
                // purge. Have the supervisor retry before making a recovery copy.
                let mut closed = db.prepare("SELECT closed_at FROM closed WHERE room_hash=?")?;
                for hash in names.iter().filter_map(|s| room_hash(s)) {
                    if closed.exists([hash])? {
                        return Err(Error::Invalid);
                    }
                }
            }
            _ if version == wok_store::SCHEMA_VERSION
                && (name == EVENTS || room_hash(name).is_some()) =>
            {
                if !wok_store::verify_snapshot_accounting(&db)? {
                    return Err(Error::Invalid);
                }
            }
            _ => return Err(Error::Invalid),
        }
    }
    Ok(())
}

/// Take a consistent private recovery copy of the running or stopped daemon.
/// This includes any private local receipts. Use ordinary export for sharing.
pub fn backup(relay: Relay, source: &Path, target: &Path) -> Result<()> {
    let source = directory(source)?;
    stage(&source, target, |dest| {
        Snapshot::pin(&source, relay)?.save(&source, relay, dest)
    })
}

/// Restore offline into a new directory. No existing data is overwritten.
/// The operator must reconcile subsequent purges and revocations before use.
pub fn restore(relay: Relay, source: &Path, target: &Path) -> Result<()> {
    let source = directory(source)?;
    stage(&source, target, |dest| {
        let bytes = read_small(&source.join(MANIFEST), MAX_MANIFEST_BYTES)?;
        if read_small(&source.join(COMPLETE), 64)? != hex::encode(Sha256::digest(&bytes)).as_bytes()
        {
            return Err(Error::Invalid);
        }
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        let names = inventory(&source, relay, true)?;
        if manifest.relay != relay
            || manifest.version != VERSION
            || manifest.files.keys().ne(&names)
        {
            return Err(Error::Invalid);
        }
        for name in &names {
            let path = dest.join(name);
            let mut file = new_file(&path)?;
            io::copy(&mut File::open(source.join(name))?, &mut file)?;
            file.sync_all()?;
            if checksum(&path)? != manifest.files[name] {
                return Err(Error::Invalid);
            }
        }
        verify(dest, &names)
    })
}

#[cfg(test)]
mod tests;
