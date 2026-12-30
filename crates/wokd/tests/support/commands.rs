//! The commands an operator runs beside a relay: `--version`, `check` and
//! `status`.

use super::*;
use std::process::{Command, Output};

/// Run `wokd` with `args` to its end.
fn wokd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wokd"))
        .args(args)
        .output()
        .unwrap()
}

/// What it printed, to both outputs.
fn said(output: &Output) -> String {
    [&output.stdout[..], &output.stderr[..]]
        .map(String::from_utf8_lossy)
        .concat()
}

#[test]
fn the_version_flag_names_the_version() {
    for flag in ["--version", "-V"] {
        let output = wokd(&[flag]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            said(&output),
            format!("wokd {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

/// `wokd check` passes the files a relay takes and refuses the rest, without
/// repeating a value or touching the data directory.
#[test]
fn check_tells_a_file_a_relay_takes_from_one_it_refuses() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let path = tmp.path().join("wokd.toml");
    let (alice, bob) = (Keys::generate(), Keys::generate());
    let check = |text: &str| {
        std::fs::write(&path, text).unwrap();
        wokd(&["check", "--config", path.to_str().unwrap()])
    };
    let url = "wss://relay.example/events";

    // A member named twice is one member, as it is to the relay.
    let good = config_text(&data, &[&alice, &bob, &alice], url, "");
    let passed = check(&good);
    assert!(passed.status.success(), "{passed:?}");
    assert_eq!(
        said(&passed),
        format!("{}: valid; members: 2\n", path.display())
    );

    let secret = alice.secret_key().to_bech32().unwrap();
    for (bad, reason) in [
        (
            good.replace(&bob.public_key().to_bech32().unwrap(), &secret),
            "members[1]",
        ),
        (format!("{good}no_such_setting = 1\n"), "no_such_setting"),
        (format!("{good}{secret}\n"), "not valid TOML"),
    ] {
        let refused = check(&bad);
        assert_eq!(refused.status.code(), Some(2), "{refused:?}");
        let said = said(&refused);
        assert!(said.contains(reason), "{reason}: {said}");
        assert!(!said.contains(&secret), "{said}");
    }
    assert!(!data.exists(), "a check makes no data directory");

    for args in [
        &["check"][..],
        &["check", "--config"],
        &["check", "--data", "x"],
        &["check", "--config", "/nonexistent/wokd.toml"],
    ] {
        let wrong = wokd(args);
        assert_eq!(wrong.status.code(), Some(2), "{args:?}: {wrong:?}");
    }
}

/// The built relay and its configuration file, for `wokd status` to ask.
#[cfg(unix)]
struct Asked {
    tmp: TempDir,
    port: u16,
}

#[cfg(unix)]
impl Asked {
    fn new() -> Self {
        Self {
            tmp: TempDir::new().unwrap(),
            port: free_port(),
        }
    }

    fn data(&self) -> std::path::PathBuf {
        self.tmp.path().join("data")
    }

    fn config(&self) -> std::path::PathBuf {
        self.tmp.path().join("wokd.toml")
    }

    fn url(&self) -> String {
        format!("ws://127.0.0.1:{}{PATH}", self.port)
    }

    /// Make `text` the configuration file, with this relay's address.
    fn write(&self, text: &str) {
        let text = format!("listen = \"127.0.0.1:{}\"\n{text}", self.port);
        std::fs::write(self.config(), text).unwrap();
    }

    fn status(&self, flag: &str) -> Output {
        let path = match flag {
            "--data" => self.data(),
            _ => self.config(),
        };
        wokd(&["status", flag, path.to_str().unwrap()])
    }

    /// The running relay's answer, which `flag` finds.
    fn answer(&self, flag: &str) -> String {
        let output = self.status(flag);
        assert!(output.status.success(), "{output:?}");
        said(&output)
    }
}

/// The relay's own keys and its members' stay out of what it says, and
/// asking one that is not there makes nothing.
#[cfg(unix)]
#[test]
fn status_answers_while_the_relay_runs_and_counts_without_naming_a_key() {
    let relay = Asked::new();
    let alice = Keys::generate();
    relay.write(&config_text(
        &relay.data(),
        &[&alice],
        &relay.url(),
        "max_connections = 8",
    ));
    let before = relay.status("--config");
    assert_eq!(before.status.code(), Some(1), "{before:?}");
    assert!(!relay.data().exists(), "asking made no data directory");

    let client = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let daemon = Daemon::start(&relay.config());
    client.block_on(async {
        let mut socket = member_once_listening(&relay.url(), &alice).await;
        let event = note(&alice, "counted");
        assert_eq!(publish(&mut socket, &event).await[2], true);
        for flag in ["--config", "--data"] {
            let text = relay.answer(flag);
            let lines: Vec<&str> = text.lines().collect();
            let running = format!("wokd {}, running for ", env!("CARGO_PKG_VERSION"));
            assert!(lines[0].starts_with(&running), "{text}");
            assert_eq!(lines[1], "members: 1", "{text}");
            assert_eq!(lines[2], "connections: 1 of 8", "{text}");
            assert!(lines[3].ends_with(" of 67108864 bytes (0%)"), "{text}");
            assert!(!lines[3].starts_with("store: 0 "), "{text}");
            assert!(lines[4].starts_with("disk: "), "{text}");
            assert_eq!(lines[5], "AUTH attempts naming another URL: 0", "{text}");
            assert_eq!(lines[6], "last reload: none since it started", "{text}");
            assert_eq!(lines.len(), 7, "{text}");
            for key in [
                alice.public_key().to_bech32().unwrap(),
                alice.public_key().to_hex(),
            ] {
                assert!(!text.contains(&key), "{text}");
            }
        }
    });

    // Killed, it leaves its socket behind, which the next one replaces.
    drop(daemon);
    let socket = relay.data().join("wokd.sock");
    assert!(socket.exists());
    let killed = relay.status("--data");
    assert_eq!(killed.status.code(), Some(1), "{killed:?}");
    let mut daemon = Daemon::start(&relay.config());
    daemon.wait_for("wokd serving its members");
    relay.answer("--data");
    daemon.stop();
    assert!(!socket.exists(), "a clean stop removes it");
    let after = relay.status("--config");
    assert_eq!(after.status.code(), Some(1), "{after:?}");

    for args in [&["status"][..], &["status", "--config"], &["status", "x"]] {
        let wrong = wokd(args);
        assert_eq!(wrong.status.code(), Some(2), "{args:?}: {wrong:?}");
    }
}

/// SIGHUP returns nothing, so this is how an operator learns whether a
/// removal took. The file is asked about while it is the one refused.
#[cfg(unix)]
#[test]
fn status_says_what_a_reload_did_while_the_refused_file_is_still_in_place() {
    let relay = Asked::new();
    let (alice, bob) = (Keys::generate(), Keys::generate());
    let text =
        |member: &Keys, extra: &str| config_text(&relay.data(), &[member], &relay.url(), extra);
    relay.write(&text(&alice, ""));
    let mut daemon = Daemon::start(&relay.config());
    daemon.wait_for("wokd serving its members");

    let secret = alice.secret_key().to_bech32().unwrap();
    let good = text(&bob, "relay_information = false");
    let pasted = good.replace(&bob.public_key().to_bech32().unwrap(), &secret);
    relay.write(&pasted);
    daemon.signal("-HUP");
    daemon.wait_for("reload refused");
    let answer = relay.answer("--config");
    let refused = format!(
        " ago, refused, nothing changed: {}: members[0]",
        relay.config().display()
    );
    assert!(answer.contains(&refused), "{answer}");
    assert!(answer.contains("\nmembers: 1\n"), "{answer}");
    assert!(!answer.contains(&secret), "{answer}");

    // Not TOML at all: the file no longer says where the data is.
    relay.write(&format!("{good}\n{secret}"));
    daemon.signal("-HUP");
    daemon.wait_for("reload refused");
    let unreadable = relay.status("--config");
    assert_eq!(unreadable.status.code(), Some(2), "{unreadable:?}");
    let said = said(&unreadable);
    assert!(said.contains("wokd status --data"), "{said}");
    assert!(!said.contains(&secret), "{said}");
    let answer = relay.answer("--data");
    assert!(answer.contains("not valid TOML"), "{answer}");
    assert!(!answer.contains(&secret), "{answer}");

    relay.write(&good);
    daemon.signal("-HUP");
    daemon.wait_for("membership changed");
    let answer = relay.answer("--config");
    assert!(
        answer.contains(" ago, applied: members added 1, removed 1\n"),
        "{answer}"
    );
    assert!(
        answer.ends_with("\nchanged, but only a restart applies it: relay_information\n"),
        "{answer}"
    );
    daemon.stop();
}

/// The socket is a convenience: a relay that cannot make one says so in its
/// log and serves its members all the same.
#[cfg(unix)]
#[test]
fn a_relay_that_cannot_make_its_socket_still_serves() {
    let tmp = TempDir::new().unwrap();
    // Not a socket, so not one that a killed relay left; and a path longer
    // than a socket's may be.
    let taken = tmp.path().join("taken");
    std::fs::create_dir(&taken).unwrap();
    std::fs::write(taken.join("wokd.sock"), "kept").unwrap();
    let long = tmp.path().join("d".repeat(120));
    let client = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for data in [&taken, &long] {
        let relay = Asked::new();
        let alice = Keys::generate();
        relay.write(&config_text(data, &[&alice], &relay.url(), ""));
        let daemon = Daemon::start(&relay.config());
        client.block_on(async {
            let mut socket = member_once_listening(&relay.url(), &alice).await;
            let event = note(&alice, "served without a socket");
            assert_eq!(publish(&mut socket, &event).await[2], true);
        });
        let status = relay.status("--config");
        assert_eq!(status.status.code(), Some(1), "{status:?}");
        let log = daemon.stop();
        assert!(log.contains("`wokd status` cannot ask this relay"), "{log}");
    }
    let kept = std::fs::read_to_string(taken.join("wokd.sock")).unwrap();
    assert_eq!(kept, "kept");
}
