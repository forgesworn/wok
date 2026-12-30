use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use nostr::key::Keys;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use tempfile::{Builder, TempDir};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::Error;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};
use wok_ws::PATH;

use super::{Socket, auth, config_text, free_port, note, publish, query, receive};

struct Stack {
    dir: TempDir,
    project: String,
    image: String,
    port: u16,
}

impl Stack {
    fn new(image: String) -> Self {
        let dir = Builder::new().prefix("wok-tls-").tempdir().unwrap();
        let project = dir
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_ascii_lowercase();
        Self {
            dir,
            project,
            image,
            port: free_port(),
        }
    }

    fn prepare(&self, keeper: &Keys, url: &str) -> Connector {
        let dir = self.dir.path();
        std::fs::write(
            dir.join("compose.yaml"),
            include_str!("../../../../deploy/compose.yaml"),
        )
        .unwrap();
        std::fs::write(
            dir.join("nginx.conf"),
            include_str!("../../../../deploy/nginx.conf"),
        )
        .unwrap();
        self.configure(&[keeper], url);
        let ca = certificates(dir);
        let mut roots = RootCertStore::empty();
        roots.add(ca).unwrap();
        #[allow(deprecated, reason = "a loopback test needs no post-quantum keys")]
        let client =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        Connector::Rustls(Arc::new(client))
    }

    /// Puts a new `wokd.toml` in place of any old one, as many editors do.
    fn configure(&self, keepers: &[&Keys], url: &str) {
        let config = config_text(
            Path::new("/data"),
            keepers,
            url,
            "listen = \"0.0.0.0:7447\"\nsockets_per_address = 256\n",
        );
        let new = self.dir.path().join("wokd.toml.new");
        std::fs::write(&new, config).unwrap();
        std::fs::rename(new, self.dir.path().join("wokd.toml")).unwrap();
    }

    /// Runs one line of the guide as an operator would type it.
    fn type_line(&self, line: &str) -> Output {
        Command::new("sh")
            .current_dir(self.dir.path())
            .env("WOK_IMAGE", &self.image)
            .env("WOK_HTTPS_BIND", "127.0.0.1")
            .env("WOK_HTTPS_PORT", self.port.to_string())
            .env("COMPOSE_FILE", "compose.yaml")
            .env("COMPOSE_PROJECT_NAME", &self.project)
            .args(["-c", line])
            .output()
            .unwrap()
    }

    fn compose(&self, args: &[&str]) -> std::io::Result<Output> {
        Command::new("docker")
            .current_dir(self.dir.path())
            .env("WOK_IMAGE", &self.image)
            .env("WOK_HTTPS_BIND", "127.0.0.1")
            .env("WOK_HTTPS_PORT", self.port.to_string())
            .args([
                "compose",
                "--file",
                "compose.yaml",
                "--project-name",
                &self.project,
            ])
            .args(args)
            .output()
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Ok(logs) = self.compose(&["logs", "--no-color"])
        {
            eprintln!(
                "{}{}",
                String::from_utf8_lossy(&logs.stdout),
                String::from_utf8_lossy(&logs.stderr)
            );
        }
        match self.compose(&["down", "--volumes"]) {
            Ok(output) if output.status.success() => (),
            other => eprintln!("could not clean up the Compose test: {other:?}"),
        }
    }
}

fn checked(output: Output, step: &str) -> Output {
    assert!(
        output.status.success(),
        "{step}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn certificates(dir: &Path) -> CertificateDer<'static> {
    std::fs::create_dir(dir.join("tls")).unwrap();
    std::fs::write(dir.join("leaf.ext"), "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").unwrap();
    for args in [
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Wok smoke test CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ]
        .as_slice(),
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
            "tls/privkey.pem",
            "-out",
            "leaf.csr",
        ],
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "1",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
            "-out",
            "tls/fullchain.pem",
        ],
    ] {
        let output = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        checked(output, "generate a test certificate");
    }
    CertificateDer::from_pem_file(dir.join("ca.pem")).unwrap()
}

async fn open(url: &str, connector: &Connector) -> Result<Socket, Error> {
    connect_async_tls_with_config(url, None, false, Some(connector.clone()))
        .await
        .map(|(socket, _)| socket)
}

async fn authenticate(socket: &mut Socket, url: &str, keys: &Keys) -> Value {
    let challenge = receive(socket).await;
    assert_eq!(challenge[0], "AUTH", "{challenge}");
    auth(socket, url, challenge[1].as_str().unwrap(), keys).await
}

#[tokio::test]
#[ignore = "requires OpenSSL, Docker Compose and a locally available WOK_TEST_IMAGE"]
async fn packaged_relay_behind_tls() {
    let image = std::env::var("WOK_TEST_IMAGE").expect("set WOK_TEST_IMAGE to an available image");
    let stack = Stack::new(image);
    let url = format!("wss://127.0.0.1:{}{PATH}", stack.port);
    let keeper = Keys::generate();
    let connector = stack.prepare(&keeper, &url);
    checked(
        stack.compose(&["config", "--quiet"]).unwrap(),
        "validate Compose",
    );
    checked(stack.compose(&["up", "--detach"]).unwrap(), "start Compose");

    let mut socket = timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(socket) = open(&url, &connector).await {
                break socket;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the TLS relay becomes ready with a trusted certificate");
    assert_eq!(authenticate(&mut socket, &url, &keeper).await[2], true);
    let event = note(&keeper, "through the deployed TLS proxy");
    assert_eq!(publish(&mut socket, &event).await[2], true);
    let filter = json!({"ids": [event.id]});
    assert_eq!(
        query(&mut socket, filter.clone()).await.unwrap(),
        [serde_json::to_value(&event).unwrap()]
    );
    let relay = checked(
        stack.compose(&["ps", "--quiet", "wokd"]).unwrap(),
        "identify the relay",
    );
    let relay = str::from_utf8(&relay.stdout).unwrap().trim();
    assert!(!relay.is_empty(), "wokd is running");
    let inspect = Command::new("docker")
        .args([
            "inspect",
            "--format",
            "{{json .HostConfig.PortBindings}}",
            relay,
        ])
        .output()
        .unwrap();
    let bindings: Value =
        serde_json::from_slice(&checked(inspect, "inspect relay port bindings").stdout).unwrap();
    assert!(
        bindings.is_null()
            || bindings
                .as_object()
                .is_some_and(|bindings| bindings.is_empty()),
        "the relay publishes no ports: {bindings}"
    );

    let mut outsider = open(&url, &connector).await.unwrap();
    assert_eq!(
        authenticate(&mut outsider, &url, &Keys::generate()).await[2],
        false
    );
    assert_eq!(
        query(&mut outsider, filter.clone()).await.unwrap_err()[0],
        "CLOSED"
    );

    // Keeper and refused socket plus two more hold all four proxy slots.
    let _third = open(&url, &connector).await.unwrap();
    let _fourth = open(&url, &connector).await.unwrap();
    let blocked = open(&url, &connector).await.unwrap_err();
    assert!(
        matches!(&blocked, Error::Http(reply) if reply.status().as_u16() == 429),
        "{blocked}"
    );

    timeout(Duration::from_secs(60), async {
        loop {
            let health = Command::new("docker")
                .args(["inspect", "--format", "{{.State.Health.Status}}", relay])
                .output()
                .unwrap();
            let health = checked(health, "read the relay's health").stdout;
            if health.trim_ascii() == b"healthy" {
                break;
            }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the relay passes its health check");

    // The guide's own steps for a change of members, taken from its text.
    let second = Keys::generate();
    stack.configure(&[&keeper, &second], &url);
    let steps: Vec<_> = include_str!("../../../../deploy/README.md")
        .split("```sh\n")
        .find(|block| block.contains(" wokd check "))
        .and_then(|block| block.split("```").next())
        .expect("the guide says how to change the members")
        .lines()
        .collect();
    let [check, restart, status] = steps[..] else {
        panic!("the guide's steps are check, restart, status: {steps:?}");
    };
    let answer = checked(stack.type_line(check), "check the new members");
    let answer = String::from_utf8_lossy(&answer.stdout);
    assert!(answer.contains("valid; members: 2"), "{answer}");
    checked(stack.type_line(restart), "restart the relay");
    timeout(Duration::from_secs(20), async {
        loop {
            let answer = stack.type_line(status);
            if answer.status.success() {
                let answer = String::from_utf8_lossy(&answer.stdout).into_owned();
                assert!(answer.lines().any(|line| line == "members: 2"), "{answer}");
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the restarted relay says how many members it has");
    let mut socket = timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(socket) = open(&url, &connector).await {
                break socket;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the proxy finds the restarted relay");
    assert_eq!(authenticate(&mut socket, &url, &second).await[2], true);
    assert_eq!(
        query(&mut socket, filter).await.unwrap(),
        [serde_json::to_value(&event).unwrap()]
    );
}
