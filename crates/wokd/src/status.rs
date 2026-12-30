//! What `wokd status` shows, and the socket a running relay shows it on.
//!
//! The socket is in the data directory, for the relay's own user. The relay
//! reads nothing from whoever connects: it sends finished text and closes. So
//! there is no request to check, and a `wokd` newer than the relay it asks
//! has no format to disagree with it about. The text is counts, setting names
//! and why a reload was refused, never a key.

// Only Unix has the socket, so elsewhere nothing reads what is kept here.
#![cfg_attr(not(unix), allow(dead_code))]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use crate::{MemberChange, Reloaded};

/// The socket's name in the data directory.
const SOCKET: &str = "wokd.sock";

/// How long an answer waits for the store and the disk before it goes
/// without them.
const SPACE_WAIT: Duration = Duration::from_secs(2);

/// How long a client may take to accept an answer, which fits in the
/// socket's buffer.
const SEND_WAIT: Duration = Duration::from_secs(1);

/// How long [`ask`] waits for an answer.
const ASK_WAIT: Duration = Duration::from_secs(10);

/// What reloads have done since the relay started.
#[derive(Debug, Default)]
pub(crate) struct Reloads {
    last: Option<(Instant, Result<MemberChange, String>)>,
    /// The settings only a restart applies that differed from the relay's
    /// own when it last took a file.
    restart_only: Vec<&'static str>,
}

impl Reloads {
    pub(crate) fn applied(&mut self, done: &Reloaded) {
        self.last = Some((Instant::now(), Ok(done.members)));
        self.restart_only.clone_from(&done.restart_only);
    }

    /// `reason` is shown as it is, so it must repeat no value from the file.
    pub(crate) fn refused(&mut self, reason: &str) {
        self.last = Some((Instant::now(), Err(reason.to_owned())));
    }
}

/// What a running relay can say about itself.
pub(crate) struct Status {
    pub(crate) started: Instant,
    pub(crate) max_connections: usize,
    pub(crate) max_store_bytes: u64,
    pub(crate) min_free_bytes: u64,
    pub(crate) reloads: Arc<Mutex<Reloads>>,
    /// Asked for each answer, and quick to give.
    pub(crate) counts: Box<dyn Fn() -> Counts + Send + Sync>,
    /// Asked for each answer, on the blocking pool: the store's figure waits
    /// for its writer.
    pub(crate) space: Arc<dyn Fn() -> Space + Send + Sync>,
}

pub(crate) struct Counts {
    pub(crate) members: usize,
    pub(crate) connections: usize,
    /// AUTH events that named another relay URL than `url`.
    pub(crate) mismatches: u64,
}

pub(crate) struct Space {
    /// The bytes the store counts against its limit.
    pub(crate) used: Result<u64, String>,
    /// The bytes free on the store's disk.
    pub(crate) free: Result<u64, String>,
}

impl Status {
    /// The answer, with `space` if it was read in time.
    fn text(&self, space: Option<&Space>) -> String {
        let counts = (self.counts)();
        let mut lines = vec![
            format!(
                "wokd {}, running for {}",
                env!("CARGO_PKG_VERSION"),
                roughly(self.started.elapsed())
            ),
            format!("members: {}", counts.members),
            format!(
                "connections: {} of {}",
                counts.connections, self.max_connections
            ),
        ];
        match space {
            Some(space) => {
                lines.push(match &space.used {
                    Ok(used) => format!(
                        "store: {used} of {} bytes ({}%)",
                        self.max_store_bytes,
                        u128::from(*used) * 100 / u128::from(self.max_store_bytes.max(1))
                    ),
                    Err(error) => format!("store: could not be read: {error}"),
                });
                lines.push(match &space.free {
                    Ok(free) => format!(
                        "disk: {free} bytes free; the store leaves at least {}",
                        self.min_free_bytes
                    ),
                    Err(error) => format!("disk: free space could not be read: {error}"),
                });
            }
            None => lines.push("store and disk: not read, the store is busy".to_owned()),
        }
        lines.push(format!(
            "AUTH attempts naming another URL: {}",
            counts.mismatches
        ));
        let reloads = self.reloads.lock().unwrap_or_else(PoisonError::into_inner);
        lines.push(match &reloads.last {
            None => "last reload: none since it started".to_owned(),
            Some((at, Ok(change))) if change.unchanged() => format!(
                "last reload: {} ago, applied: members unchanged",
                roughly(at.elapsed())
            ),
            Some((at, Ok(change))) => format!(
                "last reload: {} ago, applied: members added {}, removed {}",
                roughly(at.elapsed()),
                change.added,
                change.removed
            ),
            Some((at, Err(reason))) => format!(
                "last reload: {} ago, refused, nothing changed: {reason}",
                roughly(at.elapsed())
            ),
        });
        if !reloads.restart_only.is_empty() {
            lines.push(format!(
                "changed, but only a restart applies it: {}",
                reloads.restart_only.join(", ")
            ));
        }
        lines.push(String::new());
        lines.join("\n")
    }
}

/// `span` in its two largest units.
fn roughly(span: Duration) -> String {
    let seconds = span.as_secs();
    let (days, hours) = (seconds / 86_400, seconds / 3_600 % 24);
    let (minutes, seconds) = (seconds / 60 % 60, seconds % 60);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds} s"),
        (0, 0, _) => format!("{minutes} min {seconds} s"),
        (0, _, _) => format!("{hours} h {minutes} min"),
        _ => format!("{days} d {hours} h"),
    }
}

/// The status socket, answered until this is dropped, which removes it.
pub(crate) struct Listening {
    path: PathBuf,
    task: JoinHandle<()>,
}

impl Drop for Listening {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Answer on a socket in `dir` with `status`. The caller holds the
/// directory's lock and keeps holding it until the result is dropped, so a
/// socket already there was left by a relay that was killed. The relay does
/// its work without a socket too, so one that cannot be made is only logged.
#[cfg(unix)]
pub(crate) fn listen(dir: &Path, status: Status) -> Option<Listening> {
    let path = dir.join(SOCKET);
    match bind(&path) {
        Ok(listener) => Some(Listening {
            path,
            task: tokio::spawn(answer(listener, status, SPACE_WAIT)),
        }),
        Err(error) => {
            tracing::warn!(
                "`wokd status` cannot ask this relay: no {SOCKET} in its data directory: {error}"
            );
            None
        }
    }
}

/// Elsewhere there is no such socket to answer on.
#[cfg(not(unix))]
pub(crate) fn listen(_: &Path, _: Status) -> Option<Listening> {
    None
}

/// Bind `path` for the relay's own user, in place of a socket already there.
/// Anything else with that name is left alone, and is an error.
#[cfg(unix)]
fn bind(path: &Path) -> io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
    if std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_socket()) {
        std::fs::remove_file(path)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

/// Answer one client at a time, waiting `patience` at most for the store.
#[cfg(unix)]
async fn answer(listener: tokio::net::UnixListener, status: Status, patience: Duration) {
    use tokio::io::AsyncWriteExt as _;
    let mut reading: Option<JoinHandle<Space>> = None;
    loop {
        let Ok((mut client, _)) = listener.accept().await else {
            // Out of file descriptors, most likely: let some close.
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        // A read that has not come back is waited for again, not joined by
        // another, so a stuck store holds one of the pool's threads at most.
        // One that came back after its client had gone is out of date.
        let mut read = match reading.take() {
            Some(read) if !read.is_finished() => read,
            _ => {
                let space = Arc::clone(&status.space);
                tokio::task::spawn_blocking(move || space())
            }
        };
        let space = tokio::time::timeout(patience, &mut read).await;
        reading = Some(read);
        let text = status.text(space.ok().and_then(Result::ok).as_ref());
        let _ = tokio::time::timeout(SEND_WAIT, client.write_all(text.as_bytes())).await;
    }
}

/// Ask the relay that has its data in `dir` for its status.
#[cfg(unix)]
pub fn ask(dir: &Path) -> Result<String, AskError> {
    use std::io::Read as _;
    let path = dir.join(SOCKET);
    let asked = std::os::unix::net::UnixStream::connect(&path).and_then(|relay| {
        relay.set_read_timeout(Some(ASK_WAIT))?;
        let mut text = String::new();
        relay.take(64 * 1024).read_to_string(&mut text)?;
        Ok(text)
    });
    match asked {
        Ok(text) if text.is_empty() => Err(AskError::Closed(path)),
        Ok(text) => Ok(text),
        Err(error) => Err(match error.kind() {
            io::ErrorKind::PermissionDenied => AskError::Denied(path, error),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => AskError::Silent(path),
            _ => AskError::Nobody(path, error),
        }),
    }
}

/// Elsewhere a relay has no socket to be asked on.
#[cfg(not(unix))]
pub fn ask(_: &Path) -> Result<String, AskError> {
    Err(AskError::Unsupported)
}

/// Why a relay's status could not be had.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    #[error(
        "no relay answered at {path}: {1}; it is not running or not yet started, its version \
         has no status socket, or its log says why it could not make one",
        path = .0.display()
    )]
    Nobody(PathBuf, io::Error),
    #[error("{path}: {1}; run this as the user the relay runs as", path = .0.display())]
    Denied(PathBuf, io::Error),
    #[error("the relay at {path} gave no answer in time", path = .0.display())]
    Silent(PathBuf),
    #[error("the relay at {path} closed without an answer; it may be stopping", path = .0.display())]
    Closed(PathBuf),
    #[error("a running relay can be asked for its status on Unix-like systems only")]
    Unsupported,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relay of 12 members with a store of 1000 bytes, 250 of them used.
    fn status(space: impl Fn() -> Space + Send + Sync + 'static) -> Status {
        Status {
            started: Instant::now(),
            max_connections: 32,
            max_store_bytes: 1000,
            min_free_bytes: 7,
            reloads: Arc::default(),
            counts: Box::new(|| Counts {
                members: 12,
                connections: 5,
                mismatches: 3,
            }),
            space: Arc::new(space),
        }
    }

    fn quarter_full() -> Space {
        Space {
            used: Ok(250),
            free: Ok(4096),
        }
    }

    fn reloaded(added: usize, removed: usize, restart_only: &[&'static str]) -> Reloaded {
        Reloaded {
            members: MemberChange {
                added,
                removed,
                members: 12,
            },
            restart_only: restart_only.to_vec(),
        }
    }

    #[test]
    fn a_span_is_given_in_its_two_largest_units() {
        for (seconds, expected) in [
            (0, "0 s"),
            (59, "59 s"),
            (60, "1 min 0 s"),
            (3_599, "59 min 59 s"),
            (3_600, "1 h 0 min"),
            (86_399, "23 h 59 min"),
            (86_400, "1 d 0 h"),
            (40 * 86_400 + 5 * 3_600, "40 d 5 h"),
        ] {
            assert_eq!(roughly(Duration::from_secs(seconds)), expected);
        }
    }

    #[test]
    fn the_text_gives_every_count_beside_its_limit() {
        assert_eq!(
            status(quarter_full).text(Some(&quarter_full())),
            format!(
                "wokd {}, running for 0 s\n\
                 members: 12\n\
                 connections: 5 of 32\n\
                 store: 250 of 1000 bytes (25%)\n\
                 disk: 4096 bytes free; the store leaves at least 7\n\
                 AUTH attempts naming another URL: 3\n\
                 last reload: none since it started\n",
                env!("CARGO_PKG_VERSION")
            )
        );
    }

    #[test]
    fn a_figure_that_could_not_be_read_says_so() {
        let status = status(quarter_full);
        let failed = Space {
            used: Err("event database lock poisoned".to_owned()),
            free: Err("no such directory".to_owned()),
        };
        let text = status.text(Some(&failed));
        assert!(
            text.contains("\nstore: could not be read: event database lock poisoned\n"),
            "{text}"
        );
        assert!(
            text.contains("\ndisk: free space could not be read: no such directory\n"),
            "{text}"
        );
        let text = status.text(None);
        assert!(
            text.contains("\nstore and disk: not read, the store is busy\n"),
            "{text}"
        );
    }

    /// A refusal is what the last reload did, but the relay still waits for
    /// a restart to apply what the file before it changed.
    #[test]
    fn the_text_says_what_the_last_reload_did_and_what_awaits_a_restart() {
        let status = status(quarter_full);
        let last = |record: &dyn Fn(&mut Reloads)| {
            record(&mut status.reloads.lock().unwrap());
            let text = status.text(Some(&quarter_full()));
            let at = text.find("last reload: ").unwrap();
            text[at..].to_owned()
        };
        assert_eq!(
            last(&|reloads| reloads.applied(&reloaded(1, 2, &["url", "workers"]))),
            "last reload: 0 s ago, applied: members added 1, removed 2\n\
             changed, but only a restart applies it: url, workers\n"
        );
        assert_eq!(
            last(&|reloads| reloads.refused("wokd.toml: members[0] is not an npub public key")),
            "last reload: 0 s ago, refused, nothing changed: \
             wokd.toml: members[0] is not an npub public key\n\
             changed, but only a restart applies it: url, workers\n"
        );
        assert_eq!(
            last(&|reloads| reloads.applied(&reloaded(0, 0, &[]))),
            "last reload: 0 s ago, applied: members unchanged\n"
        );
    }

    #[cfg(unix)]
    mod socket {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::mpsc;

        use super::*;

        /// Ask the relay in `dir`, off the runtime that answers.
        async fn asked(dir: &Path) -> Result<String, AskError> {
            let dir = dir.to_owned();
            tokio::task::spawn_blocking(move || ask(&dir))
                .await
                .unwrap()
        }

        #[tokio::test]
        async fn a_socket_left_behind_is_replaced_and_dropping_it_removes_it() {
            let tmp = tempfile::TempDir::new().unwrap();
            let path = tmp.path().join(SOCKET);
            // A listener's file outlives it, as a killed relay's does.
            drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
            assert!(matches!(
                asked(tmp.path()).await,
                Err(AskError::Nobody(_, error)) if error.kind() == io::ErrorKind::ConnectionRefused
            ));

            let listening = listen(tmp.path(), status(quarter_full)).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            // One that connects and never reads holds nobody up.
            let idle = std::os::unix::net::UnixStream::connect(&path).unwrap();
            let text = asked(tmp.path()).await.unwrap();
            assert!(text.contains("\nmembers: 12\n"), "{text}");
            drop((idle, listening));

            assert!(!path.exists());
            assert!(matches!(
                asked(tmp.path()).await,
                Err(AskError::Nobody(_, error)) if error.kind() == io::ErrorKind::NotFound
            ));
        }

        #[tokio::test]
        async fn a_file_of_that_name_is_left_alone() {
            let tmp = tempfile::TempDir::new().unwrap();
            let path = tmp.path().join(SOCKET);
            std::fs::write(&path, "kept").unwrap();
            assert!(listen(tmp.path(), status(quarter_full)).is_none());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
        }

        /// A store that does not answer is not read again until it has, and
        /// what it then says is read afresh.
        #[tokio::test]
        async fn a_stuck_store_is_reported_busy_and_holds_one_thread() {
            let tmp = tempfile::TempDir::new().unwrap();
            let listener = bind(&tmp.path().join(SOCKET)).unwrap();
            let (release, released) = mpsc::channel::<()>();
            let released = Mutex::new(released);
            let reads = Arc::new(AtomicU64::new(0));
            let counted = Arc::clone(&reads);
            let status = status(move || {
                let read = counted.fetch_add(1, Ordering::Relaxed) + 1;
                let _ = released.lock().unwrap().recv();
                Space {
                    used: Ok(read * 100),
                    free: Ok(0),
                }
            });
            let answering = tokio::spawn(answer(listener, status, Duration::from_millis(50)));
            for _ in 0..3 {
                let text = asked(tmp.path()).await.unwrap();
                assert!(text.contains("the store is busy"), "{text}");
            }
            assert_eq!(reads.load(Ordering::Relaxed), 1);

            // From here on every read comes straight back. The first one's
            // figure, 100, is from before anyone asked again.
            drop(release);
            let deadline = Instant::now() + Duration::from_secs(10);
            let text = loop {
                let text = asked(tmp.path()).await.unwrap();
                if !text.contains("the store is busy") {
                    break text;
                }
                assert!(Instant::now() < deadline, "{text}");
            };
            assert!(text.contains("\nstore: "), "{text}");
            let text = asked(tmp.path()).await.unwrap();
            assert!(!text.contains("store: 100 of"), "{text}");
            answering.abort();
        }
    }
}
