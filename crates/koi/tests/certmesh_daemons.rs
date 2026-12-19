//! Gate 2 (plan Phase 2): real `koi` daemons hold a hand-built roster.
//! Gate 3 (plan Phase 3, at the end): a mesh founded with `koi certmesh
//! found` and changed through the one approval path, as the operator would.
//!
//! Every daemon is a private child process with a throwaway data folder, its
//! HTTP port and its peer port both OS-assigned on loopback, and every other
//! capability off: nothing is announced, nothing listens beyond loopback and
//! nothing on the host changes. The roster is built here from keys generated
//! for the test and given to the daemons through the provisional
//! `/v1/certmesh` surface, as the trial's Gate 2 harness did.
//!
//! Certmesh starts only in Koi running as its service account (ADR-048 D1,
//! `koi_compose::cores::certmesh_runs_as`), so every daemon test is ignored
//! on a developer's account and runs once, at the gate, as the account `koi`
//! in a Linux container with systemd as its first process:
//! `sh scripts/lab/certmesh-daemons.sh`. The one test that runs by default
//! shows a Koi run as a user starts no Certmesh. On Windows the daemon tests
//! are the owner's kit (`scripts/lab/certmesh-windows-account.ps1`) until
//! hosted Windows runners take them.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use base64::Engine as _;
use koi_certmesh::document::{
    self as doc, Authority, Duties, Evidence, Hash, Head, KeyId, Link, Member, Mode, OperatorKey,
    PublicKey, RecoveryKey, RecoveryRole, Role, Roster,
};
use serde_json::{json, Value};

// ── Daemons ────────────────────────────────────────────────────────────

/// A fresh folder for one test. Short: the local authority's socket path
/// under it must fit `sun_path` (108 bytes on Windows too).
fn scratch(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("kc{}-{n}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch folder");
    dir
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .new_agent()
}

/// One daemon: a child process and its HTTP endpoint and token.
struct Daemon {
    child: Child,
    dir: PathBuf,
    peer_bind: String,
    mdns: bool,
    http: String,
    token: String,
}

impl Daemon {
    /// Starts a daemon on `dir`. `peer_port` 0 asks the OS for a port.
    fn start(dir: &Path, peer_bind: &str, peer_port: u16) -> Self {
        Self::start_with(dir, peer_bind, peer_port, false)
    }

    /// As `start`, with Koi's mDNS on when `mdns` is set: only inside the
    /// lab container, never on the host.
    fn start_with(dir: &Path, peer_bind: &str, peer_port: u16, mdns: bool) -> Self {
        Self::launch(dir, peer_bind, peer_port, mdns)
    }

    /// The environment a daemon and its `koi` commands share.
    fn env(command: &mut Command, dir: &Path) {
        command
            .env("KOI_DATA_DIR", dir.join("data"))
            .env("XDG_RUNTIME_DIR", dir)
            .env("ProgramData", dir)
            .env("KOI_NO_CREDENTIAL_STORE", "1");
    }

    fn launch(dir: &Path, peer_bind: &str, peer_port: u16, mdns: bool) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let config = dir.join("koi.toml");
        std::fs::write(&config, "version = 1\n").unwrap();
        let breadcrumb = if cfg!(windows) {
            dir.join("koi").join("koi.endpoint")
        } else {
            dir.join("koi.endpoint")
        };
        let _ = std::fs::remove_file(&breadcrumb);
        let mut command = Command::new(env!("CARGO_BIN_EXE_koi"));
        command
            .arg("--daemon")
            .args(["--config", config.to_str().unwrap()])
            .args(["--port", "0", "--http-bind", "127.0.0.1"])
            .args([
                "--peer-bind",
                peer_bind,
                "--peer-port",
                &peer_port.to_string(),
            ])
            // Each daemon its own local ACME port, should its DNS run.
            .args(["--acme-port", "0"])
            .args(if mdns { &[][..] } else { &["--no-mdns"][..] })
            .args([
                "--no-ipc",
                "--no-dns",
                "--no-health",
                "--no-proxy",
                "--no-udp",
                "--no-runtime",
                "--no-mcp-http",
                "--no-webhooks",
            ])
            // Every log line, so Gate 3 can show the words are not in it.
            .env("KOI_LOG", "debug")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join("daemon.log"))
                    .unwrap(),
            );
        Self::env(&mut command, dir);
        let mut child = command.spawn().expect("spawn koi daemon");
        let deadline = Instant::now() + Duration::from_secs(60);
        let (http, token) = loop {
            if let Ok(text) = std::fs::read_to_string(&breadcrumb) {
                let mut lines = text.lines();
                if let (Some(endpoint), Some(token)) = (lines.next(), lines.next()) {
                    if let Some(token) = token.trim().strip_prefix("dat:") {
                        break (endpoint.trim().to_string(), token.to_string());
                    }
                }
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("daemon exited early: {status}");
            }
            assert!(
                Instant::now() < deadline,
                "daemon never published its endpoint"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        Self {
            child,
            dir: dir.to_path_buf(),
            peer_bind: peer_bind.to_string(),
            mdns,
            http,
            token,
        }
    }

    fn get(&self, path: &str) -> Value {
        agent()
            .get(format!("{}{path}", self.http))
            .header("x-koi-token", &self.token)
            .call()
            .unwrap_or_else(|e| panic!("GET {path}: {e}"))
            .body_mut()
            .read_json()
            .unwrap()
    }

    fn post(&self, path: &str, body: Value) -> Result<Value, String> {
        agent()
            .post(format!("{}{path}", self.http))
            .header("x-koi-token", &self.token)
            .send_json(&body)
            .map_err(|e| e.to_string())?
            .body_mut()
            .read_json()
            .map_err(|e| e.to_string())
    }

    fn status(&self) -> Value {
        self.get("/v1/certmesh/status")
    }

    fn peers(&self) -> Vec<String> {
        let mut names: Vec<String> = self.get("/v1/certmesh/peers")["peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    }

    /// Gives the daemon its mesh's pin on the local authority socket, as
    /// local administration: no token may give a pin (Gate 9).
    fn give_pin(&self, pin: &Hash, hints: &[String]) -> Value {
        let answer = authority(
            self,
            json!({"op": "pin", "pin": doc::hex(pin), "hints": hints}),
        );
        assert!(answer.get("error").is_none(), "pin: {answer}");
        answer
    }

    /// Offers a hand-built proof on the local authority socket.
    fn offer(&self, proof: &[Vec<u8>]) -> Value {
        let b64 = base64::engine::general_purpose::STANDARD;
        let answer = authority(
            self,
            json!({"op": "offer",
                   "proof": proof.iter().map(|f| b64.encode(f)).collect::<Vec<_>>()}),
        );
        assert!(answer.get("error").is_none(), "offer: {answer}");
        answer
    }

    fn key(&self) -> KeyId {
        unhex(self.status()["key"].as_str().expect("key"))
    }

    fn listener(&self) -> String {
        self.status()["listener"].as_str().unwrap().to_string()
    }

    /// Ends the process: a clean stop through the admin endpoint, or a kill.
    fn halt(&mut self, kill: bool) {
        if kill {
            let _ = self.child.kill();
        } else {
            let _ = self.post("/v1/admin/shutdown", json!({}));
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "daemon did not stop");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Starts the process again on the same folder; `port` 0 asks the OS.
    fn resume(&mut self, port: u16) {
        let bind = self.peer_bind.clone();
        *self = Self::launch(&self.dir.clone(), &bind, port, self.mdns);
    }

    fn restart(&mut self, kill: bool, port: u16) {
        self.halt(kill);
        self.resume(port);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Follows `/v1/events` and sends each `certmesh.peers_changed` set, with
/// when it arrived.
fn follow_peers(d: &Daemon) -> mpsc::Receiver<(Instant, Vec<String>)> {
    let (tx, rx) = mpsc::channel();
    let response = agent()
        .get(format!("{}/v1/events", d.http))
        .header("x-koi-token", &d.token)
        .config()
        .timeout_global(None)
        .build()
        .call()
        .expect("events");
    std::thread::spawn(move || {
        let reader = BufReader::new(response.into_body().into_reader());
        let mut event = String::new();
        for line in reader.lines() {
            let Ok(line) = line else { return };
            if let Some(name) = line.strip_prefix("event:") {
                event = name.trim().to_string();
            } else if let Some(data) = line.strip_prefix("data:") {
                if event == "certmesh.peers_changed" {
                    let wire: Value = serde_json::from_str(data.trim()).unwrap();
                    let mut names: Vec<String> = wire["data"]["peers"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|p| p["name"].as_str().unwrap().to_string())
                                .collect()
                        })
                        .unwrap_or_default();
                    names.sort();
                    if tx.send((Instant::now(), names)).is_err() {
                        return;
                    }
                }
            }
        }
    });
    rx
}

fn wait_for<T>(what: &str, limit: Duration, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(v) = probe() {
            return v;
        }
        assert!(Instant::now() < deadline, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn unhex(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

// ── A hand-built mesh ──────────────────────────────────────────────────

fn generate() -> PqdsaKeyPair {
    PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap()
}

fn public(key: &PqdsaKeyPair) -> PublicKey {
    PublicKey::from_slice(key.public_key().as_ref()).unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A mesh whose keys were generated for this test: a recovery key, an
/// operator key and a founder machine that runs nowhere.
struct Mesh {
    operator: PqdsaKeyPair,
    genesis: Vec<u8>,
    authority: Authority,
    pin: Hash,
    /// The proof so far: the first roster, then each successor.
    proof: Vec<Vec<u8>>,
}

fn member(key: KeyId, name: &str, duties: u8) -> Member {
    Member {
        key,
        name: name.into(),
        duties: Duties(duties),
        evidence: Evidence::Invite,
        role: Role::Member,
        web: None,
        renewal: None,
        guest: None,
    }
}

fn hash_of(frame: &[u8]) -> Hash {
    doc::roster_hash(doc::Envelope::split(frame).unwrap().body)
}

impl Mesh {
    fn new() -> Self {
        let recovery = generate();
        let operator = generate();
        let authority = Authority {
            recovery: vec![RecoveryKey {
                role: RecoveryRole::Recovery,
                key: public(&recovery),
            }],
            operators: vec![OperatorKey {
                key: public(&operator),
                name: "operator".into(),
            }],
            cosigner: None,
            stamp_window_s: koi_certmesh::chain::DEFAULT_STAMP_WINDOW_S,
            suffix: "home.internal".into(),
            web: None,
        };
        let mut genesis_roster = Roster {
            head: Head {
                epoch: 0,
                number: 0,
                signed_at_ms: now_ms() - 1000,
                link: None,
            },
            authority: authority.clone(),
            members: vec![member(public(&generate()).id(), "founder", 0)],
            guests: Vec::new(),
            removed: Vec::new(),
            restored: Vec::new(),
            mode: Mode::Automatic,
            join: None,
            revocations: None,
        };
        genesis_roster.normalize();
        let genesis = doc::signed_roster(&genesis_roster, &recovery, Vec::new()).unwrap();
        let pin = hash_of(&genesis);
        Self {
            operator,
            proof: vec![genesis.clone()],
            genesis,
            authority,
            pin,
        }
    }

    /// The next roster: `members` as (key, name, keeper), `removed` keys.
    fn next(&mut self, members: &[(KeyId, &str, bool)], removed: &[KeyId]) -> Vec<Vec<u8>> {
        let number = self.proof.len() as u64;
        let mut roster = Roster {
            head: Head {
                epoch: 0,
                number,
                signed_at_ms: now_ms(),
                link: Some(Link {
                    pin: self.pin,
                    previous: hash_of(self.proof.last().unwrap()),
                    anchor: hash_of(&self.genesis),
                }),
            },
            authority: self.authority.clone(),
            members: members
                .iter()
                .map(|(k, n, keeper)| member(*k, n, if *keeper { Duties::KEEPER } else { 0 }))
                .collect(),
            guests: Vec::new(),
            removed: removed.to_vec(),
            restored: Vec::new(),
            mode: Mode::Automatic,
            join: None,
            revocations: None,
        };
        roster.normalize();
        self.proof
            .push(doc::signed_roster(&roster, &self.operator, Vec::new()).unwrap());
        // The proof a member offers: the first roster and the newest.
        vec![self.genesis.clone(), self.proof.last().unwrap().clone()]
    }
}

/// Three daemons A (keeper), B and C and an outsider O, all given the pin.
/// A holds the roster; B and C ask A for it; O asks and is never listed.
struct Three {
    mesh: Mesh,
    a: Daemon,
    b: Daemon,
    c: Daemon,
    keys: [KeyId; 3],
    _root: PathBuf,
}

impl Three {
    fn start(with_outsider: bool) -> (Self, Option<Daemon>) {
        let root = scratch("three");
        let mesh = Mesh::new();
        let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
        a.give_pin(&mesh.pin, &[]);
        let at_a = vec![a.listener()];
        let b = Daemon::start(&root.join("b"), "127.0.0.1", 0);
        b.give_pin(&mesh.pin, &at_a);
        let c = Daemon::start(&root.join("c"), "127.0.0.1", 0);
        c.give_pin(&mesh.pin, &[at_a[0].clone(), b.listener()]);
        let outsider = with_outsider.then(|| {
            let o = Daemon::start(&root.join("outsider"), "127.0.0.1", 0);
            o.give_pin(&mesh.pin, &at_a);
            o
        });
        let keys = [a.key(), b.key(), c.key()];
        let mut three = Self {
            mesh,
            a,
            b,
            c,
            keys,
            _root: root,
        };
        let proof = three.mesh.next(&three.members(&[0, 1, 2]), &[]);
        assert_eq!(three.a.offer(&proof)["outcome"], "adopted");
        three.settle();
        (three, outsider)
    }

    fn members(&self, which: &[usize]) -> Vec<(KeyId, &'static str, bool)> {
        which
            .iter()
            .map(|i| (self.keys[*i], ["a", "b", "c"][*i], *i == 0))
            .collect()
    }

    fn settle(&self) {
        wait_for("every link joined", Duration::from_secs(20), || {
            (self.a.peers() == names(&["b", "c"])
                && self.b.peers() == names(&["a", "c"])
                && self.c.peers() == names(&["a", "b"]))
            .then_some(())
        });
    }
}

// ── Gate 2 ─────────────────────────────────────────────────────────────

/// Gate 2: listed machines accept each other, and an unlisted key is
/// refused. The outsider holds the pin and calls A from the start; it is
/// shown no roster and no member lists it among its peers.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn listed_machines_accept_each_other_and_an_unlisted_key_is_refused() {
    let (three, outsider) = Three::start(true);
    let outsider = outsider.unwrap();
    for d in [&three.a, &three.b, &three.c] {
        let s = d.status();
        assert_eq!(s["state"], "member", "{s}");
        assert_eq!(s["freshness"], "fresh", "{s}");
        assert_eq!(s["number"], 1);
    }
    assert_eq!(three.a.status()["keeper"], true);
    std::thread::sleep(Duration::from_secs(2));
    let s = outsider.status();
    assert_eq!(s["state"], "asking", "{s}");
    assert!(s["roster"].is_null(), "{s}");
    assert!(outsider.peers().is_empty());
    for d in [&three.a, &three.b, &three.c] {
        assert!(!d.peers().contains(&"outsider".to_string()));
    }
}

/// Gate 2: an application following B's verified peers on `/v1/events`
/// sees C leave without asking again, within a second of A adopting the
/// removal (loopback; the LAN reading between the two named machines is
/// the owner's kit). C is shown nothing and reports itself Cut off with how
/// many members refuse it.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn a_removal_reaches_every_connected_member_within_a_second_and_the_removed_one_is_cut_off() {
    let (mut three, _) = Three::start(false);
    let events = follow_peers(&three.b);
    // The stream is open once B's first change arrives or a moment passes.
    std::thread::sleep(Duration::from_millis(500));
    while events.try_recv().is_ok() {}
    let removal = three.mesh.next(&three.members(&[0, 1]), &[three.keys[2]]);
    let started = Instant::now();
    assert_eq!(three.a.offer(&removal)["outcome"], "adopted");
    let at_a = started.elapsed();
    assert!(!three.a.peers().contains(&"c".to_string()));
    let (arrived, peers) = loop {
        let (at, peers) = events
            .recv_timeout(Duration::from_secs(2))
            .expect("B's application heard the removal");
        if peers == names(&["a"]) {
            break (at, peers);
        }
    };
    let at_b = arrived.duration_since(started);
    eprintln!(
        "removal: A's peers changed {} ms and B's application heard it {} ms after the offer",
        at_a.as_millis(),
        at_b.as_millis()
    );
    assert_eq!(peers, names(&["a"]));
    assert!(at_b < Duration::from_secs(1), "{at_b:?}");
    assert_eq!(three.b.status()["number"], 2);
    let s = wait_for("C cut off", Duration::from_secs(20), || {
        let s = three.c.status();
        (s["state"] == "cut-off" && s["state_reason"].as_str().unwrap().starts_with("Reached 2"))
            .then_some(s)
    });
    eprintln!("removed machine: {}", s["state_reason"]);
    assert_eq!(
        s["state_reason"],
        "Reached 2 members, and all 2 refuse this machine"
    );
    assert_eq!(s["number"], 1, "C never adopts the roster that removes it");
    assert!(three.c.peers().is_empty());
}

/// Gate 2: a machine that can reach nobody says so and is not Cut off until
/// its window ends.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn a_machine_that_reaches_nobody_says_so_and_stays_a_member() {
    let (three, _) = Three::start(false);
    let Three {
        a, mut b, mut c, ..
    } = three;
    b.halt(true);
    c.halt(true);
    let s = wait_for("A alone", Duration::from_secs(60), || {
        let s = a.status();
        s["verified"].as_array().unwrap().is_empty().then_some(s)
    });
    eprintln!("alone: {}: {}", s["state"], s["state_reason"]);
    assert_eq!(
        (s["state"].as_str(), s["freshness"].as_str()),
        (Some("member"), Some("fresh"))
    );
    assert!(
        s["state_reason"]
            .as_str()
            .unwrap()
            .contains("alone: none of the other 2 members can be reached"),
        "{s}"
    );
}

/// Gate 2: a machine whose roster went stale while it was off comes up to
/// date at its own first call, and no member has to reach it: it comes back
/// on a new port, where no member has an address for it.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn a_stale_machine_catches_up_at_its_own_first_call() {
    let (mut three, _) = Three::start(false);
    three.c.halt(false);
    let newcomer = public(&generate()).id();
    let mut members = three.members(&[0, 1, 2]);
    members.push((newcomer, "d", false));
    let change = three.mesh.next(&members, &[]);
    assert_eq!(three.a.offer(&change)["outcome"], "adopted");
    wait_for("B follows", Duration::from_secs(5), || {
        (three.b.status()["number"] == 2).then_some(())
    });
    three.c.resume(0);
    let c = &three.c;
    let s = wait_for("C caught up", Duration::from_secs(20), || {
        let s = c.status();
        (s["number"] == 2).then_some(s)
    });
    assert_eq!(s["state"], "member", "{s}");
    wait_for("C rejoined", Duration::from_secs(20), || {
        (c.peers() == names(&["a", "b"])).then_some(())
    });
}

/// Gate 2: a restart after a clean stop keeps the roster, the checkpoint
/// and every remembered removal, the state is the one the saved state
/// gives, and the links join again with no step by anyone.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn a_restart_after_a_clean_stop_keeps_everything_and_rejoins() {
    let (mut three, _) = Three::start(false);
    let removal = three.mesh.next(&three.members(&[0, 1]), &[three.keys[2]]);
    assert_eq!(three.a.offer(&removal)["outcome"], "adopted");
    wait_for("B follows", Duration::from_secs(5), || {
        (three.b.status()["number"] == 2).then_some(())
    });
    let before = three.b.status();
    three.b.restart(false, 0);
    let b = &three.b;
    let after = b.status();
    for field in ["roster", "number", "epoch", "removed", "pin", "key"] {
        assert_eq!(after[field], before[field], "{field}");
    }
    assert_eq!(after["removed"], 1);
    wait_for("B rejoined A", Duration::from_secs(20), || {
        (b.peers() == names(&["a"]) && b.status()["state"] == "member").then_some(())
    });
}

/// Gate 2: a restart after a kill at random points keeps everything and
/// never yields a lower roster. Ten kills; runs at the gate.
#[test]
#[ignore = "long: ten kill-and-restart rounds; runs at the gate"]
fn a_member_killed_at_random_points_restarts_on_what_it_saved_and_rejoins() {
    let (mut three, _) = Three::start(false);
    let mut seed = now_ms() | 1;
    let mut random = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for round in 0..10 {
        // A roster change races the kill of B.
        let mut members = three.members(&[0, 1, 2]);
        let extra = public(&generate()).id();
        members.push((extra, "x", false));
        let change = three.mesh.next(&members, &[]);
        let number = (three.mesh.proof.len() - 1) as u64;
        assert_eq!(three.a.offer(&change)["outcome"], "adopted");
        std::thread::sleep(Duration::from_millis(random(400)));
        let seen = three.b.status()["number"].as_u64().unwrap();
        three.b.restart(true, 0);
        let after = three.b.status()["number"].as_u64().unwrap();
        assert!(after >= seen, "round {round}: {after} < {seen}");
        wait_for("B current and joined", Duration::from_secs(30), || {
            (three.b.status()["number"] == number && three.b.peers().len() == 2).then_some(())
        });
    }
}

/// Gate 2: two machines that call each other at once, and a machine that
/// restarts while its peer may still hold the old connection, each settle
/// on one connection with no step by anyone. Every link here began with
/// crossing calls; B is then killed and comes back on the same peer port.
/// Settled means Joined on both ends and staying Joined: the Joined time
/// only grows over three presence-free seconds.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn crossing_calls_and_a_restart_on_an_old_connection_settle_on_one() {
    let (mut three, _) = Three::start(false);
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    // B moves to a fixed port first, so its kill leaves A's link to that
    // very address.
    three.b.restart(false, port);
    three.settle();
    three.b.restart(true, port);
    three.settle();
    let joined_for = |d: &Daemon, name: &str| -> u64 {
        d.status()["links"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"] == name)
            .and_then(|l| l["joined_for_ms"].as_u64())
            .unwrap_or(0)
    };
    let first = (joined_for(&three.a, "b"), joined_for(&three.b, "a"));
    std::thread::sleep(Duration::from_secs(3));
    let later = (joined_for(&three.a, "b"), joined_for(&three.b, "a"));
    assert!(
        later.0 > first.0 && later.1 > first.1,
        "{first:?} {later:?}"
    );
}

/// Gate 2 and P9: a member whose peer port is closed to calls from outside
/// joins through its own calls and says itself that it cannot be called,
/// with the step that fixes it. C first runs reachable, so A and B prove an
/// IPv4 loopback address for it. C then stops; A's and B's calls to that
/// address get no answer. C comes back on the same port but listening on
/// IPv6 loopback only, and calls over IPv4: the address A and B hold answers
/// nothing, and C's calls join the links. (Windows answers a call to
/// 127.0.0.1 at a listener bound to 127.0.0.3, so two IPv4 loopback
/// addresses would not do.)
///
/// A member says this machine cannot be called only on evidence: its own
/// last call to the address it holds got no answer. So C comes back only
/// once A and B have each called it and got none (found at the wrap-up: C
/// came back first, and A rightly said its last call, made before C moved,
/// was answered). A call still in flight when C's joins proves nothing, as
/// on Windows, where a call to a closed loopback port takes about two
/// seconds to fail; then C stops and returns again (at most three rounds).
#[test]
#[ignore = "long: about 45 seconds on Windows; runs at the gate"]
fn p9_a_member_no_one_can_call_joins_by_calling_and_says_how_to_fix_it() {
    let root = scratch("p9");
    let mut mesh = Mesh::new();
    let port_c = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    a.give_pin(&mesh.pin, &[]);
    let b = Daemon::start(&root.join("b"), "127.0.0.1", 0);
    b.give_pin(&mesh.pin, &[a.listener()]);
    let mut c = Daemon::start(&root.join("c"), "127.0.0.1", port_c);
    c.give_pin(&mesh.pin, &[a.listener(), b.listener()]);
    let members = [
        (a.key(), "a", true),
        (b.key(), "b", false),
        (c.key(), "c", false),
    ];
    assert_eq!(a.offer(&mesh.next(&members, &[]))["outcome"], "adopted");
    wait_for("all joined", Duration::from_secs(30), || {
        (c.peers() == names(&["a", "b"]) && a.peers() == names(&["b", "c"])).then_some(())
    });
    c.halt(false);
    c.peer_bind = "::1".into();
    let link_to_c = |d: &Daemon| {
        d.status()["links"]
            .as_array()
            .and_then(|links| links.iter().find(|l| l["name"] == "c").cloned())
            .unwrap_or_default()
    };
    let mut found = None;
    let mut last = Vec::new();
    for round in 1..=3 {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let seen = [link_to_c(&a), link_to_c(&b)];
            if seen.iter().all(|l| l["no_answer"] == true) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "A and B called C and got no answer: not within 90s; their links to C: {seen:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        c.resume(port_c);
        let deadline = Instant::now() + Duration::from_secs(20);
        while found.is_none() && Instant::now() < deadline {
            let s = c.status();
            let links = s["links"].as_array().unwrap();
            last = links.clone();
            if links.len() == 2
                && links
                    .iter()
                    .all(|l| l["state"] == "joined" && l["peer_answered"] == false)
            {
                found = Some(s);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if found.is_some() {
            eprintln!("P9: both links said it in round {round}");
            break;
        }
        eprintln!("P9: round {round} ended with C's links {last:?}");
        c.halt(false);
    }
    let s = found.expect("C told by both members that it cannot be called");
    eprintln!("P9: {}", s["state_reason"]);
    assert_eq!(s["state"], "member");
    assert_eq!(c.peers(), names(&["a", "b"]), "C joined by its own calls");
    let reason = s["state_reason"].as_str().unwrap();
    assert!(
        reason.contains("2 members cannot call this machine"),
        "{reason}"
    );
    assert!(reason.contains("open it"), "{reason}");
}

/// Gate 2: while strangers keep A's door full, a roster change still
/// crosses the Joined links within the one-second line, and a member at a
/// known address joins a link. Strangers come from 127.0.0.10 to .17, four
/// held connections each, renewed as the door times them out; the members
/// are at 127.0.0.1, an address A's links know. What an outsider's call
/// from an unknown address does is printed for the ledger.
#[test]
#[ignore = "long: the door holds strangers for its 10-second time; runs at the gate"]
fn a_full_door_does_not_stop_a_roster_change_or_a_member_at_a_known_address() {
    let (mut three, _) = Three::start(false);
    let target: SocketAddr = three.a.listener().parse().unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flood = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let mut held = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    held.retain(|(at, _): &(Instant, tokio::net::TcpStream)| {
                        at.elapsed() < Duration::from_secs(9)
                    });
                    for host in 10..18u8 {
                        for _ in 0..4 {
                            let socket = tokio::net::TcpSocket::new_v4().unwrap();
                            if socket
                                .bind(SocketAddr::from(([127, 0, 0, host], 0)))
                                .is_err()
                            {
                                continue;
                            }
                            if let Ok(Ok(s)) = tokio::time::timeout(
                                Duration::from_millis(200),
                                socket.connect(target),
                            )
                            .await
                            {
                                held.push((Instant::now(), s));
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            });
        })
    };
    std::thread::sleep(Duration::from_secs(2));
    let events = follow_peers(&three.b);
    std::thread::sleep(Duration::from_millis(500));
    while events.try_recv().is_ok() {}
    // A member at a known address comes back while the door is full.
    three.c.restart(true, 0);
    wait_for(
        "C joined A through a full door",
        Duration::from_secs(30),
        || three.a.peers().contains(&"c".to_string()).then_some(()),
    );
    let removal = three.mesh.next(&three.members(&[0, 1]), &[three.keys[2]]);
    let started = Instant::now();
    assert_eq!(three.a.offer(&removal)["outcome"], "adopted");
    let arrived = loop {
        let (at, peers) = events.recv_timeout(Duration::from_secs(2)).expect("heard");
        if peers == names(&["a"]) {
            break at;
        }
    };
    let took = arrived.duration_since(started);
    eprintln!(
        "full door: B's application heard the removal {} ms after the offer",
        took.as_millis()
    );
    assert!(took < Duration::from_secs(1));
    // An outsider from an address no member knows.
    let outsider = Daemon::start(&scratch("outsider"), "127.0.0.1", 0);
    outsider.give_pin(&three.mesh.pin, &[three.a.listener()]);
    std::thread::sleep(Duration::from_secs(5));
    eprintln!(
        "full door: an unknown caller is {}",
        outsider.status()["state_reason"]
    );
    stop.store(true, Ordering::Relaxed);
    flood.join().unwrap();
}

/// Gate 2: one daemon holds links to 249 peers the test runs in process
/// with the crate. Its memory and the time a roster change takes to reach
/// all of them are printed for the ledger. Idle traffic is not counted
/// here: that needs a capture (the container kit).
#[test]
#[ignore = "long: 249 in-process peers; runs at the gate"]
fn one_daemon_holds_links_to_249_peers() {
    use koi_certmesh::node::{wall_clock, Node, Settings};
    let root = scratch("scale");
    let mut mesh = Mesh::new();
    let daemon = Daemon::start(&root.join("daemon"), "127.0.0.1", 0);
    daemon.give_pin(&mesh.pin, &[]);
    let at: SocketAddr = daemon.listener().parse().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let peers: Vec<_> = rt.block_on(async {
        let mut peers = Vec::new();
        for i in 0..249 {
            let node = Node::open(
                root.join(format!("p{i}")),
                Settings {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    hints: vec![at],
                    pin: Some(mesh.pin),
                },
                wall_clock(),
            )
            .await
            .unwrap();
            tokio::spawn(node.clone().run());
            peers.push(node);
        }
        peers
    });
    let mut members = vec![(daemon.key(), "daemon", true)];
    let labels: Vec<String> = (0..249).map(|i| format!("p{i}")).collect();
    for (i, p) in peers.iter().enumerate() {
        members.push((p.key(), labels[i].as_str(), false));
    }
    let started = Instant::now();
    assert_eq!(
        daemon.offer(&mesh.next(&members, &[]))["outcome"],
        "adopted"
    );
    wait_for("249 links", Duration::from_secs(300), || {
        (daemon.status()["verified"].as_array().unwrap().len() == 249).then_some(())
    });
    eprintln!("249 peers joined in {} ms", started.elapsed().as_millis());
    std::thread::sleep(Duration::from_secs(20));
    eprintln!("daemon memory: {}", memory_of(daemon.child.id()));
    let gone = peers[0].key();
    let kept: Vec<_> = members
        .iter()
        .filter(|(k, _, _)| *k != gone)
        .cloned()
        .collect();
    let removal = mesh.next(&kept, &[gone]);
    let started = Instant::now();
    assert_eq!(daemon.offer(&removal)["outcome"], "adopted");
    wait_for("the change reached all", Duration::from_secs(60), || {
        peers[1..]
            .iter()
            .all(|p| p.status().number == Some(2))
            .then_some(())
    });
    eprintln!(
        "roster change reached 248 peers in {} ms",
        started.elapsed().as_millis()
    );
    for p in &peers {
        p.stop();
    }
}

/// The resident memory of a process, as the system reports it.
fn memory_of(pid: u32) -> String {
    if cfg!(windows) {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("(Get-Process -Id {pid}).WorkingSet64"),
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        format!("{out} bytes working set")
    } else {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS"))
                    .map(str::to_string)
            })
            .unwrap_or_default()
    }
}

// ── Gate 3 ─────────────────────────────────────────────────────────────

/// A `koi` command run against `d`'s folders, as the operator would.
fn koi(d: &Daemon, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_koi"));
    command
        .args(args)
        .env("KOI_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Daemon::env(&mut command, &d.dir);
    command
}

/// Runs a `koi` command with `input` as its typing; returns whether it
/// succeeded, its standard output and its standard error.
fn koi_typed(d: &Daemon, args: &[&str], input: &str) -> (bool, String, String) {
    use std::io::Write as _;
    let mut child = koi(d, args).spawn().expect("koi");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Reads `from` until it has read `end`; returns what it read.
fn read_until(from: &mut impl std::io::Read, end: &str) -> String {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !seen.ends_with(end.as_bytes()) {
        assert_eq!(from.read(&mut byte).unwrap(), 1, "ended before {end:?}");
        seen.push(byte[0]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

/// The sheet `koi certmesh found` printed: its pin and its words in order.
fn read_sheet(sheet: &str) -> (String, Vec<String>) {
    let pin = sheet
        .lines()
        .find_map(|l| l.strip_prefix("Pin:"))
        .expect("pin")
        .trim()
        .to_string();
    let mut words = Vec::new();
    let mut tokens = sheet
        .split("Words:")
        .nth(1)
        .expect("words")
        .split_whitespace();
    while let Some(t) = tokens.next() {
        if t.ends_with('.') && t[..t.len() - 1].parse::<usize>().is_ok() {
            words.push(tokens.next().expect("a word").to_string());
        }
    }
    assert_eq!(words.len(), 24, "{sheet}");
    (pin, words)
}

/// Founds a mesh on `d` with `koi certmesh found` and the type-back.
/// Returns the pin, the words and everything the command printed.
fn found(d: &Daemon, args: &[&str]) -> (String, Vec<String>, String) {
    use std::io::Write as _;
    let mut all = vec!["certmesh", "found", "--name", "a"];
    all.extend_from_slice(args);
    let mut child = koi(d, &all).spawn().expect("koi certmesh found");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let sheet = read_until(&mut stdout, "can take over the mesh.\n");
    let (pin, words) = read_sheet(&sheet);
    let mut said = String::new();
    for _ in 0..koi_certmesh::founding::TYPE_BACK {
        let prompt = read_until(&mut stderr, ": ");
        let position: usize = prompt
            .rsplit("Type word ")
            .next()
            .unwrap()
            .trim_end_matches(": ")
            .parse()
            .unwrap_or_else(|_| panic!("{prompt}"));
        writeln!(stdin, "{}", words[position - 1]).unwrap();
        said.push_str(&prompt);
    }
    drop(stdin);
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stdout, &mut rest).unwrap();
    std::io::Read::read_to_string(&mut stderr, &mut said).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "found failed: {said}");
    (pin, words, format!("{sheet}{rest}{said}"))
}

fn state_of(d: &Daemon) -> PathBuf {
    d.dir.join("data").join("state").join("certmesh")
}

/// `d`'s local authority socket: in its runtime folder (`XDG_RUNTIME_DIR`)
/// on Linux, in its state folder on Windows.
fn authority_of(d: &Daemon) -> PathBuf {
    koi_crypto::private::authority_socket(&state_of(d), &d.dir)
}

/// One request on `d`'s local authority, as `koi certmesh` sends it.
fn authority(d: &Daemon, request: Value) -> Value {
    koi_certmesh::authority::ask(&authority_of(d), &request).expect("local authority")
}

fn error_of(answer: &Value) -> &str {
    answer["error"].as_str().unwrap_or("")
}

/// Every file under `dir`, read whole.
fn files_under(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files_under(&path, out);
        } else if kind.is_file() {
            if let Ok(bytes) = std::fs::read(&path) {
                out.push((path, bytes));
            }
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// The current roster of a proof, decoded.
fn roster_of(frame: &[u8]) -> Roster {
    Roster::parse(doc::Envelope::split(frame).unwrap().body).unwrap()
}

/// A's proof, as frames.
fn proof_of(d: &Daemon) -> Vec<Vec<u8>> {
    let b64 = base64::engine::general_purpose::STANDARD;
    authority(d, json!({"op": "proof"}))["proof"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| b64.decode(f.as_str().unwrap()).unwrap())
        .collect()
}

/// What a thief who copied A's sealed folder and can open it holds: the
/// operator key, unsealed. On Linux that takes root (the host key), which
/// the test runs as; on Windows, the account the test daemon runs as.
fn stolen_operator_key(d: &Daemon) -> PqdsaKeyPair {
    let pkcs8 = koi_crypto::private::open_sealed(
        &d.dir.join("data").join("sealed"),
        koi_crypto::private::OPERATOR_KEY_LABEL,
    )
    .expect("open the sealed operator key");
    PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pkcs8).unwrap()
}

/// The roster after `current`, changed by `change` and signed by `key`
/// alone: what a stolen operator key can make.
fn forged(proof: &[Vec<u8>], key: &PqdsaKeyPair, change: impl FnOnce(&mut Roster)) -> Vec<Vec<u8>> {
    forged_with(proof, key, change, |_| Vec::new())
}

/// As `forged`, with the attestations `extra` makes from the body.
fn forged_with(
    proof: &[Vec<u8>],
    key: &PqdsaKeyPair,
    change: impl FnOnce(&mut Roster),
    extra: impl FnOnce(&[u8]) -> Vec<doc::Attestation>,
) -> Vec<Vec<u8>> {
    let current = roster_of(proof.last().unwrap());
    let genesis = &proof[0];
    let mut roster = current.clone();
    roster.head = Head {
        epoch: current.head.epoch,
        number: current.head.number + 1,
        signed_at_ms: now_ms(),
        link: Some(Link {
            pin: hash_of(genesis),
            previous: hash_of(proof.last().unwrap()),
            anchor: hash_of(genesis),
        }),
    };
    change(&mut roster);
    roster.normalize();
    let extra = extra(&roster.encode());
    vec![
        genesis.clone(),
        doc::signed_roster(&roster, key, extra).unwrap(),
    ]
}

/// Offers `proof` to `d` and says whether `d` adopted it.
fn adopts(d: &Daemon, proof: &[Vec<u8>]) -> bool {
    let b64 = base64::engine::general_purpose::STANDARD;
    let answer = authority(
        d,
        json!({"op": "offer",
               "proof": proof.iter().map(|f| b64.encode(f)).collect::<Vec<_>>()}),
    );
    answer["outcome"] == "adopted"
}

/// A founded on the CLI, then B and C admitted through the one approval
/// path, `approve` adding whatever confirmations the mesh requires.
fn founded_three(
    root: &Path,
    found_args: &[&str],
    approve: impl Fn(&Daemon, &Value) -> Value,
) -> (Daemon, Daemon, Daemon) {
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    let (pin, _, _) = found(&a, found_args);
    let pin = unhex(&pin);
    let at_a = vec![a.listener()];
    let b = Daemon::start(&root.join("b"), "127.0.0.1", 0);
    b.give_pin(&pin, &at_a);
    let c = Daemon::start(&root.join("c"), "127.0.0.1", 0);
    c.give_pin(&pin, &at_a);
    let preview = authority(
        &a,
        json!({"op": "prepare", "change": {"admit": [
            {"name": "b", "key": doc::hex(&b.key())},
            {"name": "c", "key": doc::hex(&c.key())},
        ]}}),
    );
    assert!(preview["prepared"].is_string(), "{preview}");
    let done = approve(&a, &preview);
    assert_eq!(done["approved"], true, "{done}");
    wait_for("B and C hold the roster", Duration::from_secs(20), || {
        (b.status()["number"] == 1 && c.status()["number"] == 1).then_some(())
    });
    (a, b, c)
}

/// The approval request for `preview`, confirmed at the prompt.
fn confirmed(preview: &Value) -> Value {
    json!({"op": "approve", "prepared": preview["prepared"], "confirmed": true})
}

/// Gate 3: a mesh is founded with one command and the type-back (this
/// host; Linux as the service account in `scripts/lab/certmesh-found.sh`),
/// in manual mode, and an approval changes the mode. The sheet check
/// accepts the right words, refuses one wrong word and signs nothing.
/// After founding, the words and the recovery key are in no file under the
/// daemon's folders, in no log line at debug level and in nothing the
/// commands printed after the sheet. Status names the account and says what
/// protects the mesh and what can take it over.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate3_founding_with_the_type_back_the_sheet_check_and_no_words_left_behind() {
    let root = scratch("found");
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    let (pin, words, printed) = found(&a, &["--manual"]);
    let s = a.status();
    assert_eq!(s["state"], "member", "{s}");
    assert_eq!(s["number"], 0);
    assert_eq!(s["mode"], "manual");
    assert_eq!(s["operator_key"], true);
    assert_eq!(s["keeper"], true);
    assert!(!s["account"].as_str().unwrap().is_empty(), "{s}");
    let protects = s["protection"]["protects"].to_string();
    let takeover = s["protection"]["can_take_over"].to_string();
    eprintln!(
        "status account: {}\nprotects: {protects}\ncan take over: {takeover}",
        s["account"]
    );
    assert!(protects.contains("operator key") && protects.contains("No security key"));
    let account = s["account"].as_str().unwrap();
    let lines = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap().to_string())
            .collect()
    };
    let takeover_lines = lines(&s["protection"]["can_take_over"]);
    assert!(takeover.contains("24 recovery words"));
    assert!(
        takeover_lines.iter().any(|l| l.contains(account)),
        "{takeover}"
    );

    // A wrong word refuses; the right words match; neither signs.
    let mut wrong = words.clone();
    wrong[5] = if wrong[5] == "abandon" {
        "ability".into()
    } else {
        "abandon".into()
    };
    let (ok, _, err) = koi_typed(
        &a,
        &["certmesh", "check-sheet"],
        &format!("{pin}\n{}\n", wrong.join(" ")),
    );
    assert!(!ok && err.contains("does not match"), "{err}");
    let (ok, out, err) = koi_typed(
        &a,
        &["certmesh", "check-sheet"],
        &format!("{pin}\n{}\n", words.join(" ")),
    );
    assert!(ok && out.contains("matches"), "{out}{err}");
    assert_eq!(a.status()["number"], 0, "the sheet check signed nothing");

    // The one approval path changes the mode, after yes at the prompt.
    let (ok, _, err) = koi_typed(&a, &["certmesh", "change", "--mode", "automatic"], "no\n");
    assert!(!ok && err.contains("Not confirmed"), "{err}");
    assert_eq!(a.status()["number"], 0);
    let (ok, out, err) = koi_typed(&a, &["certmesh", "change", "--mode", "automatic"], "yes\n");
    assert!(ok, "{out}{err}");
    let s = a.status();
    assert_eq!(
        (s["number"].clone(), s["mode"].clone()),
        (json!(1), json!("automatic")),
        "{s}"
    );

    // Nothing kept: every file under the daemon's folders (state, logs,
    // the daemon's debug log) and what the commands printed after the sheet.
    let recovery = koi_certmesh::words::Secret::from_words(&words.join(" ")).unwrap();
    let recovery_key = recovery.recovery_key().unwrap();
    let pkcs8 = recovery_key.to_pkcs8v1().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut needles: Vec<(String, Vec<u8>)> = vec![
        ("recovery key (PKCS#8)".into(), pkcs8.as_ref().to_vec()),
        (
            "recovery key (hex)".into(),
            doc::hex(pkcs8.as_ref()).into_bytes(),
        ),
        (
            "recovery key (base64)".into(),
            b64.encode(pkcs8.as_ref()).into_bytes(),
        ),
    ];
    for run in words.windows(3) {
        needles.push((format!("words {run:?}"), run.join(" ").into_bytes()));
    }
    let mut files = Vec::new();
    files_under(&a.dir, &mut files);
    let after_sheet = printed
        .split("can take over the mesh.\n")
        .nth(1)
        .unwrap()
        .as_bytes()
        .to_vec();
    files.push((PathBuf::from("printed after the sheet"), after_sheet));
    assert!(files.iter().any(|(p, _)| p.ends_with("daemon.log")));
    let mut scanned = 0usize;
    for (path, bytes) in &files {
        scanned += bytes.len();
        for (what, needle) in &needles {
            assert!(
                !contains(bytes, needle),
                "{what} found in {}",
                path.display()
            );
        }
    }
    eprintln!(
        "scanned {} files, {scanned} bytes: no words, no recovery key",
        files.len()
    );
}

/// Gate 3, with a co-signature required: every member refuses a roster
/// signed by the operator key alone. The security key is a software
/// stand-in (a P-256 key in this process, flags with touch set): row 0.4
/// has not run on hardware.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate3_with_a_cosignature_required_members_refuse_the_operator_key_alone() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let root = scratch("cosign");
    let stand_in = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let mut blob = Vec::new();
    for field in [
        koi_certmesh::cosign::KEY_TYPE,
        b"nistp256",
        stand_in.public_key().as_ref(),
        b"ssh:",
    ] {
        blob.extend_from_slice(&(field.len() as u32).to_be_bytes());
        blob.extend_from_slice(field);
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let pub_file = root.join("stand-in.pub");
    std::fs::write(
        &pub_file,
        format!(
            "sk-ecdsa-sha2-nistp256@openssh.com {} software-stand-in\n",
            b64.encode(&blob)
        ),
    )
    .unwrap();
    let counter = std::sync::atomic::AtomicU32::new(1);
    let cosign = |message: &[u8]| -> String {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let flags = koi_certmesh::cosign::USER_PRESENT;
        let signed = koi_certmesh::cosign::signed_by_key(b"ssh:", flags, n, message);
        let sig = stand_in.sign(&SystemRandom::new(), &signed).unwrap();
        let (r, s) = sig.as_ref().split_at(32);
        b64.encode(koi_certmesh::cosign::blob(
            r.try_into().unwrap(),
            s.try_into().unwrap(),
            flags,
            n,
        ))
    };
    let (a, b, c) = founded_three(
        &root,
        &["--security-key", pub_file.to_str().unwrap()],
        |a, preview| {
            // Without the co-signature, the operator computer refuses too.
            let refused = authority(a, confirmed(preview));
            assert!(error_of(&refused).contains("co-signature"), "{refused}");
            let message = b64
                .decode(preview["signing_message"].as_str().unwrap())
                .unwrap();
            let mut request = confirmed(preview);
            request["cosignature"] = json!(cosign(&message));
            authority(a, request)
        },
    );
    let s = a.status();
    assert!(s["cosigner"].is_string(), "{s}");
    assert!(s["protection"]["protects"]
        .to_string()
        .contains("untested on hardware"));

    // A thief with the operator key alone: B and C refuse what it signs.
    let stolen = stolen_operator_key(&a);
    let held = proof_of(&a);
    let mode = |r: &mut Roster| r.mode = Mode::Manual;
    let proof = forged(&held, &stolen, mode);
    for d in [&b, &c] {
        assert!(
            !adopts(d, &proof),
            "a member adopted an operator-only roster"
        );
        assert_eq!(d.status()["number"], 1);
    }
    // Control: the same change with the security key's co-signature is
    // adopted, so the refusal above was the missing co-signature.
    let cosigner = roster_of(&held[0]).authority.cosigner.unwrap();
    let proof = forged_with(&held, &stolen, mode, |body| {
        let message = doc::signing_message(doc::DocType::Roster, body);
        vec![doc::Attestation {
            kind: doc::AttestationKind::Cosignature,
            id: cosigner.id(),
            bytes: b64.decode(cosign(&message)).unwrap(),
        }]
    });
    assert!(adopts(&b, &proof), "the co-signed change was refused");
}

/// R9: an operator-signed change to who may approve is refused. The
/// approval path cannot express one (the change has no authority field,
/// and an unknown field is refused), and a member refuses one a stolen
/// operator key signs.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn r9_an_operator_signed_change_to_who_may_approve_is_refused() {
    let root = scratch("r9");
    let (a, b, _c) = founded_three(&root, &[], |a, preview| authority(a, confirmed(preview)));
    let asked = authority(
        &a,
        json!({"op": "prepare", "change": {"authority": {"operators": []}}}),
    );
    assert!(error_of(&asked).contains("unknown field"), "{asked}");
    assert!(a
        .post("/v1/certmesh/prepare", json!({"authority": {}}))
        .is_err());

    let stolen = stolen_operator_key(&a);
    let second = generate();
    let proof = forged(&proof_of(&a), &stolen, |r| {
        r.authority.operators.push(OperatorKey {
            key: public(&second),
            name: "intruder".into(),
        });
    });
    assert!(
        !adopts(&b, &proof),
        "a member adopted an operator-signed authority change"
    );
    assert_eq!(b.status()["number"], 1);
    // Control: the same key signing a change that leaves the authority
    // alone is adopted, so the refusal above was the authority change.
    let proof = forged(&proof_of(&a), &stolen, |r| r.mode = Mode::Manual);
    assert!(adopts(&b, &proof), "the control change was refused");
}

/// Gate 3, with a code required: an approval without a fresh code is
/// refused, and so is a used code, and so is a guest's signing. The code is computed from the
/// enrollment `koi certmesh code enable` showed, as an authenticator would.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate3_with_a_code_required_no_code_and_a_used_code_are_refused() {
    let root = scratch("code");
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    found(&a, &[]);
    let (ok, out, err) = koi_typed(&a, &["certmesh", "code", "enable"], "");
    assert!(ok, "{err}");
    let enrolled: Value = serde_json::from_str(&out).unwrap();
    let uri = enrolled["enroll"].as_str().unwrap();
    let secret = base32_decode(
        uri.split("secret=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap(),
    );
    assert_eq!(a.status()["code_required"], true);

    let admit = |name: &str| {
        let key = doc::hex(&public(&generate()).id());
        authority(
            &a,
            json!({"op": "prepare", "change": {"admit": [{"name": name, "key": key}]}}),
        )
    };
    let first = admit("x1");
    assert_eq!(first["requires"]["code"], true, "{first}");
    let refused = authority(&a, confirmed(&first));
    assert!(error_of(&refused).contains("code"), "{refused}");
    let code = koi_certmesh::code::code_at(&secret, now_ms());
    let mut request = confirmed(&first);
    request["code"] = json!(code);
    let done = authority(&a, request);
    assert_eq!(done["approved"], true, "{done}");

    // The session ended with the batch; the same code is used now.
    let second = admit("x2");
    let mut request = confirmed(&second);
    request["code"] = json!(code);
    let refused = authority(&a, request);
    assert!(error_of(&refused).contains("already used"), "{refused}");
    assert_eq!(a.status()["number"], 1);

    // Review: signing for a guest passes the same gate, before anything
    // about the guest is looked at.
    let unconfirmed = authority(&a, json!({"op": "guest-bundle", "name": "printer"}));
    assert!(
        error_of(&unconfirmed).contains("not confirmed"),
        "{unconfirmed}"
    );
    let no_code = authority(
        &a,
        json!({"op": "guest-bundle", "name": "printer", "confirmed": true}),
    );
    assert!(error_of(&no_code).contains("code"), "{no_code}");
}

fn base32_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buffer, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in text.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c).expect("base32") as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buffer >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    out
}

/// No token approves: the HTTP surface prepares and signs nothing, and has
/// no founding or approval route. (The MCP tools are the same reads and
/// prepare, over this surface: `koi-mcp`'s tool list test.)
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate3_http_prepares_and_nothing_with_a_token_approves() {
    let root = scratch("token");
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    found(&a, &[]);
    let preview = a
        .post("/v1/certmesh/prepare", json!({"mode": "manual"}))
        .expect("prepare");
    assert!(preview["prepared"].is_string(), "{preview}");
    // Gate 9: no token gives a pin, offers a roster or joins either.
    for route in [
        "approve",
        "found",
        "found-prepare",
        "code-enable",
        "sign",
        "pin",
        "offer",
        "join",
    ] {
        let answer = a.post(
            &format!("/v1/certmesh/{route}"),
            json!({"prepared": preview["prepared"], "confirmed": true}),
        );
        assert!(answer.is_err(), "/v1/certmesh/{route} answered {answer:?}");
    }
    assert_eq!(a.status()["number"], 0, "nothing was signed");
    // Review M1: a fingerprint is evidence only when the operator types it
    // from the joining machine's screen, so an agent cannot give one, and
    // status shows none.
    let refused: Value = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .build()
        .new_agent()
        .post(format!("{}/v1/certmesh/prepare", a.http))
        .header("x-koi-token", &a.token)
        .send_json(json!({"admit_waiting": {"fingerprints": ["ab".repeat(32)]}}))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert!(
        refused.to_string().contains("an agent cannot give one"),
        "{refused}"
    );
    // The operator approves what an agent prepared, at the prompt.
    let id = preview["prepared"].as_str().unwrap();
    let (ok, out, err) = koi_typed(&a, &["certmesh", "approve", id], "yes\n");
    assert!(ok, "{out}{err}");
    assert_eq!(a.status()["mode"], "manual");
}

/// Gate 3, D1: Certmesh starts only in Koi installed for the whole
/// machine. A Koi run by hand as an ordinary account holds no Certmesh key,
/// binds no peer port, refuses a pin and offers the machine-wide install.
/// Runs by default on a developer's account; in the container, which runs
/// as root (the fallback service account), there is nothing to show.
/// Gate 4 (plan Phase 4): the operator opens a join window, B joins with an
/// invite and C with the bare join string, A's status lists both requests
/// with their source and whether their peer port answers, and one
/// `koi certmesh admit` naming C's fingerprint admits both in one roster.
/// Both become members, each roster entry records its evidence, and B
/// keeps no copy of its invite.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate4_two_machines_join_through_the_window_and_one_approval() {
    let root = scratch("g4");
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    found(&a, &[]);
    let at = a.listener();

    let (ok, out, err) = koi_typed(&a, &["certmesh", "window", "open", "--hours", "1"], "yes\n");
    assert!(ok, "window open: {out}{err}");
    let (ok, out, err) = koi_typed(&a, &["--json", "certmesh", "invite", "b", "--at", &at], "");
    assert!(ok, "invite: {out}{err}");
    let invited: Value = serde_json::from_str(out.trim()).unwrap();
    let for_b = invited["join_string"].as_str().unwrap().to_string();
    let invite_part = for_b
        .split('+')
        .nth(1)
        .and_then(|rest| rest.split('@').next())
        .expect("an invite in the string")
        .to_string();
    let (ok, out, err) = koi_typed(&a, &["--json", "certmesh", "join-string", "--at", &at], "");
    assert!(ok, "join-string: {out}{err}");
    let bare: Value = serde_json::from_str(out.trim()).unwrap();
    let for_c = bare["join_string"].as_str().unwrap().to_string();
    assert!(!for_c.contains('+'), "{for_c}");

    // Each joins with the string on standard input, never in its arguments.
    let b = Daemon::start(&root.join("b"), "127.0.0.1", 0);
    let (ok, out, err) = koi_typed(
        &b,
        &["--json", "certmesh", "join", "--name", "b"],
        &format!("{for_b}\n"),
    );
    assert!(ok, "b joins: {out}{err}");
    let c = Daemon::start(&root.join("c"), "127.0.0.1", 0);
    let (ok, out, err) = koi_typed(
        &c,
        &["--json", "certmesh", "join", "--name", "c"],
        &format!("{for_c}\n"),
    );
    assert!(ok, "c joins: {out}{err}");
    let joined_c: Value = serde_json::from_str(out.trim()).unwrap();
    let fingerprint = joined_c["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(c.status()["joining"]["fingerprint"], json!(fingerprint));

    let waiting = wait_for("A holds both requests", Duration::from_secs(30), || {
        let list = a.status()["waiting"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        (list.len() == 2 && list.iter().all(|w| w["port_answers"] == json!(true))).then_some(list)
    });
    for w in &waiting {
        assert!(w["from"].as_str().unwrap().starts_with("127.0.0.1"), "{w}");
    }

    // Typed at the prompt, as read from c's screen (review M1).
    let (ok, out, err) = koi_typed(
        &a,
        &["certmesh", "admit", "--fingerprint"],
        &format!("{fingerprint}\n\nyes\n"),
    );
    assert!(ok, "admit: {out}{err}");
    wait_for("B and C are members", Duration::from_secs(30), || {
        let (sb, sc) = (b.status(), c.status());
        (sb["number"] == sc["number"]
            && sb["number"].as_u64() >= Some(2)
            && sb["joining"].is_null()
            && sc["joining"].is_null())
        .then_some(())
    });
    let proof = proof_of(&a);
    let roster = roster_of(proof.last().unwrap());
    let evidence = |name: &str| {
        roster
            .members
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("{name} listed"))
            .evidence
    };
    assert_eq!(evidence("b"), Evidence::Invite);
    assert_eq!(evidence("c"), Evidence::Fingerprint);
    assert!(a.status()["waiting"].as_array().is_none_or(Vec::is_empty));

    // The newcomer drops its invite once its request carries the tag.
    let mut files = Vec::new();
    files_under(&b.dir, &mut files);
    for (path, bytes) in &files {
        assert!(
            !contains(bytes, invite_part.as_bytes()),
            "invite in {}",
            path.display()
        );
    }
}

/// The owner's ruling for small networks: `invite all` opens a window for
/// every machine and prints one string with no invite; two machines join
/// with it, and `admit` with no evidence admits both with one yes, recorded
/// as the weakest kind. Nothing is typed per machine.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate4_invite_all_admits_every_machine_shown_with_one_yes() {
    let root = scratch("g4all");
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    found(&a, &[]);
    let at = a.listener();
    let (ok, out, err) = koi_typed(
        &a,
        &["--json", "certmesh", "invite", "all", "--at", &at],
        "yes\n",
    );
    assert!(ok, "invite all: {out}{err}");
    let string = serde_json::from_str::<Value>(out.trim()).unwrap()["join_string"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!string.contains('+'), "no invite in the string: {string}");
    assert_eq!(a.status()["window"]["name_address"], json!(true));
    let machines: Vec<Daemon> = ["b", "c"]
        .iter()
        .map(|n| {
            let d = Daemon::start(&root.join(n), "127.0.0.1", 0);
            let (ok, out, err) = koi_typed(
                &d,
                &["--json", "certmesh", "join", "--name", n],
                &format!("{string}\n"),
            );
            assert!(ok, "{n} joins: {out}{err}");
            d
        })
        .collect();
    wait_for("A holds both requests", Duration::from_secs(30), || {
        (a.status()["waiting"].as_array().map_or(0, Vec::len) == 2).then_some(())
    });
    let (ok, out, err) = koi_typed(&a, &["certmesh", "admit"], "yes\n");
    assert!(ok, "admit: {out}{err}");
    wait_for("B and C are members", Duration::from_secs(30), || {
        machines
            .iter()
            .all(|d| d.status()["joining"].is_null() && d.status()["number"].as_u64() >= Some(2))
            .then_some(())
    });
    let roster = roster_of(proof_of(&a).last().unwrap());
    for n in ["b", "c"] {
        let m = roster.members.iter().find(|m| m.name == n).unwrap();
        assert_eq!(m.evidence, Evidence::NameAddress, "{n}");
    }
}

/// Plan Phase 4: a mesh in manual mode does not offer admission on name and
/// address, so `invite all` is refused too.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate4_a_manual_mesh_refuses_a_window_for_name_and_address() {
    let root = scratch("g4m");
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    found(&a, &["--manual"]);
    let (ok, out, err) = koi_typed(
        &a,
        &["certmesh", "window", "open", "--name-address"],
        "yes\n",
    );
    assert!(!ok, "{out}");
    assert!(err.contains("manual mode"), "{err}");
    let (ok, out, err) = koi_typed(&a, &["certmesh", "invite", "all"], "yes\n");
    assert!(!ok, "{out}");
    assert!(err.contains("manual mode"), "{err}");
}

// ADR-049's rule for a Koi run as a user holds where Certmesh runs: on
// macOS it does not run at all, and status says so instead (dev's CI,
// macos-latest, after the landing).
#[cfg(any(target_os = "linux", windows))]
#[test]
fn a_koi_run_as_a_user_starts_no_certmesh_and_offers_the_machine_install() {
    let me = koi_crypto::private::process_account();
    if koi_compose::cores::certmesh_runs_as(&me) {
        eprintln!(
            "skipped: this test runs as {}, a machine-service account",
            me.name
        );
        return;
    }
    let root = scratch("user");
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    let s = a.status();
    assert!(
        s["state_reason"].as_str().unwrap().contains("koi install"),
        "{s}"
    );
    assert!(s["key"].is_null() && s["listener"].is_null(), "{s}");
    let pin = [7u8; 32];
    assert!(koi_certmesh::authority::ask(
        &authority_of(&a),
        &json!({"op": "pin", "pin": doc::hex(&pin), "hints": []})
    )
    .is_err());
    let s = a.status();
    assert!(s["key"].is_null() && s["listener"].is_null(), "{s}");
    assert!(!state_of(&a).exists(), "a Certmesh state folder was made");
    // Nothing answers on the local authority either.
    assert!(
        koi_certmesh::authority::ask(&authority_of(&a), &json!({"op": "found-prepare"})).is_err()
    );
}

// ── Kits: the lab container and the owner's LAN trial ──────────────────

/// Set only by `scripts/lab/certmesh-mdns.sh` inside its container: the
/// test below turns on multicast and changes the container's address.
const IN_LAB_CONTAINER: &str = "KOI_CERTMESH_LAB_CONTAINER";

fn ip(args: &[&str]) {
    let status = Command::new("ip").args(args).status().expect("ip");
    assert!(status.success(), "ip {args:?}");
}

/// Gate 2, in a Linux container only: three daemons with Koi's mDNS on
/// join; then every address changes at once (the container's one address
/// is replaced) and the links join again at the new address within a
/// minute, found through the mDNS tags alone. A capture of the whole
/// change, mDNS included, holds no machine key, as raw bytes or as hex.
#[test]
#[ignore = "lab container only: scripts/lab/certmesh-mdns.sh"]
fn lab_all_addresses_change_at_once_and_mdns_rejoins_within_a_minute() {
    if std::env::var_os(IN_LAB_CONTAINER).is_none() {
        eprintln!("skipped: runs only inside the lab container");
        return;
    }
    let iface = std::env::var("KOI_LAB_IFACE").unwrap_or_else(|_| "eth0".into());
    let shown = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", &iface])
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&shown.stdout).to_string();
    let cidr = shown
        .split_whitespace()
        .skip_while(|w| *w != "inet")
        .nth(1)
        .expect("an IPv4 address")
        .to_string();
    let (old, prefix) = cidr.split_once('/').unwrap();
    let mut octets: Vec<u8> = old.split('.').map(|o| o.parse().unwrap()).collect();
    octets[3] = if octets[3] < 200 {
        octets[3] + 50
    } else {
        octets[3] - 50
    };
    let new = octets
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(".");

    let root = scratch("lab");
    let mut mesh = Mesh::new();
    let start = |name: &str| Daemon::start_with(&root.join(name), "0.0.0.0", 0, true);
    let at = |d: &Daemon| {
        let port = d.listener().rsplit(':').next().unwrap().to_string();
        format!("{old}:{port}")
    };
    let a = start("a");
    a.give_pin(&mesh.pin, &[]);
    let b = start("b");
    b.give_pin(&mesh.pin, &[at(&a)]);
    let c = start("c");
    c.give_pin(&mesh.pin, &[at(&a), at(&b)]);
    let three = [
        (a.key(), "a", true),
        (b.key(), "b", false),
        (c.key(), "c", false),
    ];
    assert_eq!(a.offer(&mesh.next(&three, &[]))["outcome"], "adopted");
    wait_for("joined", Duration::from_secs(60), || {
        [&a, &b, &c]
            .iter()
            .all(|d| d.peers().len() == 2)
            .then_some(())
    });

    let pcap = root.join("change.pcap");
    let mut dump = Command::new("tcpdump")
        .args(["-i", "any", "-U", "-w", pcap.to_str().unwrap()])
        .stderr(Stdio::piped())
        .spawn()
        .expect("tcpdump");
    {
        let mut err = BufReader::new(dump.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("listening on") {
            line.clear();
            assert!(
                err.read_line(&mut line).unwrap() > 0,
                "tcpdump did not start"
            );
        }
    }
    let changed = Instant::now();
    ip(&["addr", "add", &format!("{new}/{prefix}"), "dev", &iface]);
    ip(&["addr", "del", &cidr, "dev", &iface]);
    let on_new = |d: &Daemon| {
        let s = d.status();
        let links = s["links"].as_array().unwrap();
        links.len() == 2
            && links.iter().all(|l| {
                l["state"] == "joined"
                    && l["address"]
                        .as_str()
                        .unwrap_or("")
                        .starts_with(&format!("{new}:"))
            })
    };
    wait_for(
        "rejoined at the new address",
        Duration::from_secs(60),
        || [&a, &b, &c].iter().all(|d| on_new(d)).then_some(()),
    );
    let took = changed.elapsed();
    eprintln!(
        "LAB: all links joined again at the new address {} ms after the change",
        took.as_millis()
    );
    std::thread::sleep(Duration::from_secs(2));
    let _ = Command::new("kill")
        .args(["-INT", &dump.id().to_string()])
        .status();
    let _ = dump.wait();
    let bytes = std::fs::read(&pcap).unwrap();
    for d in [&a, &b, &c] {
        let key = d.key();
        let hex = doc::hex(&key);
        assert!(
            !bytes.windows(32).any(|w| w == key),
            "a raw key in the capture"
        );
        assert!(
            !bytes
                .windows(64)
                .any(|w| w.eq_ignore_ascii_case(hex.as_bytes())),
            "a hex key in the capture"
        );
    }
    eprintln!("LAB: {} capture bytes hold no machine key", bytes.len());
}

// ── Gate 5 ─────────────────────────────────────────────────────────────

/// A founded on the CLI with B and C admitted, every link joined.
fn founded_and_joined(root: &Path) -> (Daemon, Daemon, Daemon) {
    let (a, b, c) = founded_three(root, &[], |a, preview| authority(a, confirmed(preview)));
    wait_for("every link joined", Duration::from_secs(30), || {
        (a.peers() == names(&["b", "c"])
            && b.peers() == names(&["a", "c"])
            && c.peers() == names(&["a", "b"]))
        .then_some(())
    });
    (a, b, c)
}

fn attention_kinds(d: &Daemon) -> Vec<String> {
    d.get("/v1/certmesh/attention")["attention"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["kind"].as_str().unwrap().to_string())
        .collect()
}

/// Gate 5, removal (R2's first half, and R8): the operator previews a
/// removal with `koi certmesh remove --preview`, which says who takes it at
/// once and when the rest lapse, and approves it. Every connected member
/// refuses the removed machine within a second, the report says which
/// members hold the new roster, and the removed machine reports itself Cut
/// off. Then a stolen operator key lists it again: every member adopts that
/// roster and still refuses the key, and its attention list says so.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate5_a_removal_is_previewed_reaches_every_connected_member_within_a_second_and_is_never_undone_by_an_operator_key(
) {
    let root = scratch("g5r");
    let (a, b, c) = founded_and_joined(&root);
    let (ok, out, err) = koi_typed(&a, &["--json", "certmesh", "remove", "c", "--preview"], "");
    assert!(ok, "remove --preview: {out}{err}");
    let preview: Value = serde_json::from_str(out.trim()).unwrap();
    let summary = preview["removal"]["summary"].as_str().unwrap();
    eprintln!("removal preview: {summary}");
    assert!(summary.contains("by the 1 member connected"), "{summary}");
    assert_eq!(preview["changes"][0]["connected_here"], true);

    let events = follow_peers(&b);
    std::thread::sleep(Duration::from_millis(500));
    while events.try_recv().is_ok() {}
    let prepared = authority(&a, json!({"op": "prepare", "change": {"remove": ["c"]}}));
    let started = Instant::now();
    let done = authority(&a, confirmed(&prepared));
    assert_eq!(done["approved"], true, "{done}");
    let at_b = loop {
        let (at, peers) = events
            .recv_timeout(Duration::from_secs(2))
            .expect("B's application heard the removal");
        if peers == names(&["a"]) {
            break at.duration_since(started);
        }
    };
    eprintln!(
        "removal: B refused C {} ms after the approval began; report: {}",
        at_b.as_millis(),
        done["delivery"]["summary"]
    );
    assert!(at_b < Duration::from_secs(1), "{at_b:?}");
    assert_eq!(done["delivery"]["summary"], "reached 1 of 1");
    assert!(!a.peers().contains(&"c".to_string()));
    wait_for("C cut off", Duration::from_secs(20), || {
        (c.status()["state"] == "cut-off").then_some(())
    });

    // R8: a stolen operator key lists C again.
    let thief = stolen_operator_key(&a);
    let c_key = c.key();
    let listed_again = forged(&proof_of(&a), &thief, |r| {
        r.members.push(member(c_key, "c", 0));
        r.removed.retain(|k| *k != c_key);
    });
    assert!(
        adopts(&a, &listed_again),
        "a roster that lists a removed key is adopted"
    );
    wait_for("B adopts it too", Duration::from_secs(5), || {
        (b.status()["number"] == a.status()["number"]).then_some(())
    });
    std::thread::sleep(Duration::from_secs(3));
    for d in [&a, &b] {
        assert!(!d.peers().contains(&"c".to_string()));
        assert!(
            attention_kinds(d).contains(&"removed-listed".to_string()),
            "{:?}",
            attention_kinds(d)
        );
    }
    assert_eq!(c.status()["state"], "cut-off");
}

/// Gate 5, grants (R13): B's administrator lets A read B's status. A asks
/// over its own link and gets it; C, with no grant, is refused. Nothing
/// moved to A: it holds no grant and was given nothing. Taking the grant
/// back, or removing the member that holds one, ends the access within a
/// second.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate5_a_member_acts_on_another_only_through_a_grant_recorded_there() {
    let root = scratch("g5g");
    let (a, b, c) = founded_and_joined(&root);
    let ask =
        |d: &Daemon, name: &str| koi_typed(d, &["--json", "certmesh", "ask", name, "status"], "");
    let (ok, _, err) = ask(&a, "b");
    assert!(!ok && err.contains("grants that key no status"), "{err}");
    let (ok, out, err) = koi_typed(
        &b,
        &["--json", "certmesh", "grant", "add", "a", "status"],
        "",
    );
    assert!(ok, "grant add: {out}{err}");
    let (ok, out, err) = ask(&a, "b");
    assert!(ok, "ask: {out}{err}");
    let answer: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(answer["name"], "b");
    assert_eq!(answer["state"], "member");
    let (ok, _, err) = ask(&c, "b");
    assert!(!ok && err.contains("grants that key no status"), "{err}");
    // Nothing moved to A.
    assert_eq!(authority(&a, json!({"op": "grants"}))["grants"], json!([]));
    let listed = authority(&b, json!({"op": "grants"}));
    assert_eq!(listed["grants"][0]["key"], json!(doc::hex(&a.key())));

    // Taken back on B: A's next call is refused.
    let (ok, out, err) = koi_typed(&b, &["--json", "certmesh", "grant", "remove", "a"], "");
    assert!(ok, "grant remove: {out}{err}");
    let started = Instant::now();
    let refused = authority(&a, json!({"op": "ask", "name": "b", "operation": "status"}));
    let after_ungrant = started.elapsed();
    assert!(
        error_of(&refused).contains("grants that key no status"),
        "{refused}"
    );
    assert!(after_ungrant < Duration::from_secs(1), "{after_ungrant:?}");

    // Granted to C, then C removed: C's calls end within a second.
    authority(
        &b,
        json!({"op": "grant", "name": "c", "operations": ["status"]}),
    );
    let ok = authority(&c, json!({"op": "ask", "name": "b", "operation": "status"}));
    assert_eq!(ok["name"], "b", "{ok}");
    let prepared = authority(&a, json!({"op": "prepare", "change": {"remove": ["c"]}}));
    let started = Instant::now();
    authority(&a, confirmed(&prepared));
    let ended = wait_for("C's calls refused", Duration::from_secs(2), || {
        let answer = authority(&c, json!({"op": "ask", "name": "b", "operation": "status"}));
        (!error_of(&answer).is_empty()).then(|| started.elapsed())
    });
    eprintln!(
        "grants: taken back, refused at the next call ({} ms); C removed, its calls ended {} ms \
         after the approval began",
        after_ungrant.as_millis(),
        ended.as_millis()
    );
    assert!(ended < Duration::from_secs(1), "{ended:?}");
}

/// Gate 5, two keepers: the operator gives B the keeper duty with `koi
/// certmesh duty assign`, the healthy mesh's attention lists are empty, and
/// with B killed A and C stay members, fresh and joined. The window's end
/// is the in-crate test (`gate5_with_two_keepers_stopping_one_changes_nothing`).
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate5_with_two_keepers_stopping_one_changes_nothing() {
    let root = scratch("g5k");
    let (a, mut b, c) = founded_and_joined(&root);
    let (ok, out, err) = koi_typed(&a, &["--json", "certmesh", "duty", "suggest"], "");
    assert!(ok, "duty suggest: {out}{err}");
    let duties: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(duties["keepers"].as_array().unwrap().len(), 1, "{duties}");
    assert_eq!(
        duties["suggestions"].as_array().unwrap().len(),
        2,
        "{duties}"
    );
    let (ok, out, err) = koi_typed(&a, &["certmesh", "duty", "assign", "b"], "yes\n");
    assert!(ok, "duty assign: {out}{err}");
    wait_for("B is a keeper everywhere", Duration::from_secs(10), || {
        (b.status()["keeper"] == true && c.status()["number"] == a.status()["number"]).then_some(())
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let left: Vec<Value> = [&a, &b, &c]
            .iter()
            .flat_map(|d| {
                d.get("/v1/certmesh/attention")["attention"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        if left.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "every attention list empty: not within 20s; left: {left:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    b.halt(true);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) {
        for d in [&a, &c] {
            let s = d.status();
            assert_eq!(s["state"], "member", "{s}");
            assert_eq!(s["freshness"], "fresh", "{s}");
        }
        assert!(a.peers().contains(&"c".to_string()));
        assert!(c.peers().contains(&"a".to_string()));
        std::thread::sleep(Duration::from_millis(500));
    }
}

// ── Gate 6 ─────────────────────────────────────────────────────────────

/// `koi --json certmesh <args>` on `d`'s folders with `typed` as its
/// typing: the answer, or what it printed when it failed.
fn certmesh_json(d: &Daemon, args: &[&str], typed: &str) -> Result<Value, String> {
    let mut all = vec!["--json", "certmesh"];
    all.extend_from_slice(args);
    let (ok, out, err) = koi_typed(d, &all, typed);
    if !ok {
        return Err(format!("{out}{err}"));
    }
    serde_json::from_str(out.trim()).map_err(|e| format!("{e}: {out}{err}"))
}

/// A founded on the CLI with B and C admitted and every link joined, and
/// the words the sheet printed.
fn founded_with_words(root: &Path) -> (Daemon, Daemon, Daemon, Hash, Vec<String>) {
    let a = Daemon::start(&root.join("a"), "127.0.0.1", 0);
    let (pin, words, _) = found(&a, &[]);
    let pin = unhex(&pin);
    let at_a = vec![a.listener()];
    let b = Daemon::start(&root.join("b"), "127.0.0.1", 0);
    b.give_pin(&pin, &at_a);
    let c = Daemon::start(&root.join("c"), "127.0.0.1", 0);
    c.give_pin(&pin, &at_a);
    let preview = authority(
        &a,
        json!({"op": "prepare", "change": {"admit": [
            {"name": "b", "key": doc::hex(&b.key())},
            {"name": "c", "key": doc::hex(&c.key())},
        ]}}),
    );
    assert_eq!(authority(&a, confirmed(&preview))["approved"], true);
    wait_for("every link joined", Duration::from_secs(30), || {
        (a.peers() == names(&["b", "c"])
            && b.peers() == names(&["a", "c"])
            && c.peers() == names(&["a", "b"]))
        .then_some(())
    });
    (a, b, c, pin, words)
}

fn epoch_of(d: &Daemon) -> u64 {
    d.status()["epoch"].as_u64().unwrap_or(0)
}

/// The proof `d` holds, verified.
fn held_proof(d: &Daemon, pin: &Hash) -> koi_certmesh::chain::Proof {
    let frames = proof_of(d);
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    koi_certmesh::chain::Proof::verify(pin, &refs).unwrap()
}

/// The next roster in the epoch `proof` ends in, signed by `key` alone.
fn next_in_epoch(proof: &[Vec<u8>], key: &PqdsaKeyPair) -> Vec<Vec<u8>> {
    next_in_epoch_with(proof, key, |_| {})
}

/// As `next_in_epoch`, changed by `change`. `proof` is a member's: the
/// first roster, each later epoch's first roster, then the current one.
fn next_in_epoch_with(
    proof: &[Vec<u8>],
    key: &PqdsaKeyPair,
    change: impl FnOnce(&mut Roster),
) -> Vec<Vec<u8>> {
    let current = roster_of(proof.last().unwrap());
    // The current roster starts its epoch when it is the first roster or
    // the roster before it in the proof is of an earlier epoch.
    let starts =
        proof.len() == 1 || roster_of(&proof[proof.len() - 2]).head.epoch < current.head.epoch;
    let anchor = match (&current.head.link, starts) {
        (Some(l), false) => l.anchor,
        _ => hash_of(proof.last().unwrap()),
    };
    let mut roster = current.clone();
    roster.head = Head {
        epoch: current.head.epoch,
        number: current.head.number + 1,
        signed_at_ms: now_ms(),
        link: Some(Link {
            pin: hash_of(&proof[0]),
            previous: hash_of(proof.last().unwrap()),
            anchor,
        }),
    };
    change(&mut roster);
    roster.normalize();
    let mut out = proof.to_vec();
    if !starts {
        out.pop();
    }
    out.push(doc::signed_roster(&roster, key, Vec::new()).unwrap());
    out
}

/// Every file under `dirs` and the listed streams hold none of `words`'
/// three-word runs, and not the recovery key it gives in any encoding.
fn no_words_in(dirs: &[&Path], streams: &[(&str, &str)], words: &[String]) -> String {
    let secret = koi_certmesh::words::Secret::from_words(&words.join(" ")).unwrap();
    let pkcs8 = secret.recovery_key().unwrap().to_pkcs8v1().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut needles: Vec<(String, Vec<u8>)> = vec![
        ("recovery key (PKCS#8)".into(), pkcs8.as_ref().to_vec()),
        (
            "recovery key (hex)".into(),
            doc::hex(pkcs8.as_ref()).into_bytes(),
        ),
        (
            "recovery key (base64)".into(),
            b64.encode(pkcs8.as_ref()).into_bytes(),
        ),
    ];
    for run in words.windows(3) {
        needles.push((format!("words {run:?}"), run.join(" ").into_bytes()));
    }
    let mut files = Vec::new();
    for dir in dirs {
        files_under(dir, &mut files);
    }
    for (name, text) in streams {
        files.push((PathBuf::from(name), text.as_bytes().to_vec()));
    }
    let mut scanned = 0usize;
    for (path, bytes) in &files {
        scanned += bytes.len();
        for (what, needle) in &needles {
            assert!(
                !contains(bytes, needle),
                "{what} found in {}",
                path.display()
            );
        }
    }
    format!(
        "{} files and streams, {scanned} bytes: no words, no recovery key",
        files.len()
    )
}

fn utc_minute(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // civil_from_days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}",
        rest / 3600,
        (rest % 3600) / 60
    )
}

/// Gate 6 lines 1 to 3, R5, R14 and L2, on daemons. A is the operator
/// computer. A thief with its operator key removes B and C and keeps
/// signing; A is then wiped (stopped, its folder never used again) and a
/// fresh folder D stands in for the new computer. `koi certmesh recover`
/// on D, with the words typed, warns that fewer than half of the listed
/// members answered, shows what changed since a minute before the theft,
/// restores B and C and makes D the operator computer. B and C adopt it
/// with no step taken on either, keep the pin and refuse the thief's
/// rosters from then on, at any number; D approves a change. No words and
/// no recovery key are in any folder, log or output after the typing.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate6_a_new_computer_recovers_with_the_words_while_a_thief_keeps_signing() {
    let root = scratch("g6r");
    let (mut a, b, c, pin, words) = founded_with_words(&root);
    let (at_b, at_c) = (b.listener(), c.listener());
    let (key_b, key_c) = (b.key(), c.key());
    // Into the next minute: `--since` that minute shows the roster from
    // before the theft.
    std::thread::sleep(Duration::from_secs(61 - (now_ms() / 1000 % 60)));
    let since = utc_minute(now_ms());
    std::thread::sleep(Duration::from_secs(1));

    // The thief removes B and C, and A is wiped.
    let stolen = stolen_operator_key(&a);
    a.halt(true);
    let removal = forged(&proof_of(&b), &stolen, |r| {
        r.members.retain(|m| m.key != key_b && m.key != key_c);
        r.removed.extend([key_b, key_c]);
    });
    assert!(adopts(&b, &removal) && adopts(&c, &removal));
    let thief_rosters = AtomicU64::new(0);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let d = Daemon::start(&root.join("d-fresh"), "127.0.0.1", 0);
    let (recovered, said) = std::thread::scope(|s| {
        s.spawn(|| {
            let mut last = removal.clone();
            while !stop.load(Ordering::Relaxed) {
                last = next_in_epoch(&last, &stolen);
                let _ = adopts(&b, &last);
                let _ = adopts(&c, &last);
                thief_rosters.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let (ok, out, err) = koi_typed(
            &d,
            &[
                "--json",
                "certmesh",
                "recover",
                "--name",
                "d",
                "--at",
                &at_b,
                "--at",
                &at_c,
                "--since",
                &since,
                "--restore",
                "b",
                "--restore",
                "c",
            ],
            &format!("{}\nfew\nyes\n", words.join(" ")),
        );
        stop.store(true, Ordering::Relaxed);
        assert!(ok, "recover: {out}{err}");
        (serde_json::from_str::<Value>(out.trim()).unwrap(), err)
    });
    eprintln!(
        "thief signed {} rosters during recovery\n{said}",
        thief_rosters.load(Ordering::Relaxed)
    );
    assert!(said.contains("Fewer than half"), "{said}");
    assert!(said.contains("b is no longer listed"), "{said}");
    eprintln!("delivery: {}", recovered["delivery"]);
    assert_eq!(recovered["pin"], json!(doc::hex(&pin)));
    for m in [&b, &c, &d] {
        wait_for("the recovery roster", Duration::from_secs(20), || {
            let s = m.status();
            (s["epoch"] == 1 && s["pin"] == json!(doc::hex(&pin))).then_some(())
        });
    }
    wait_for("B, C and D joined", Duration::from_secs(30), || {
        (b.peers() == names(&["c", "d"]) && c.peers() == names(&["b", "d"])).then_some(())
    });
    let held = held_proof(&b, &pin).roster.roster;
    assert_eq!(held.authority.operators.len(), 1);
    assert_eq!(held.authority.operators[0].name, "d");
    assert!(held.removed.iter().all(|k| *k != key_b && *k != key_c));
    assert!(d.status()["operator_key"] == true);

    // The thief's rosters are refused from then on, at any number.
    let mut late = removal.clone();
    for _ in 0..3 {
        late = next_in_epoch(&late, &stolen);
    }
    let on_recovery = next_in_epoch(&proof_of(&b), &stolen);
    for m in [&b, &c] {
        assert!(!adopts(m, &late), "an epoch-0 roster after recovery");
        assert!(!adopts(m, &on_recovery), "the old operator key on epoch 1");
    }
    // D approves.
    let to = if b.status()["mode"] == "manual" {
        "automatic"
    } else {
        "manual"
    };
    let (ok, out, err) = koi_typed(&d, &["certmesh", "change", "--mode", to], "yes\n");
    assert!(ok, "{out}{err}");
    wait_for("B takes D's change", Duration::from_secs(20), || {
        (b.status()["mode"] == to).then_some(())
    });
    eprintln!(
        "scan: {}",
        no_words_in(
            &[&d.dir, &b.dir, &c.dir],
            &[("recover output", &recovered.to_string())],
            &words
        )
    );
}

fn port_of(d: &Daemon) -> u16 {
    d.listener().rsplit(':').next().unwrap().parse().unwrap()
}

/// Gate 6 lines 4, 6 and 7, R6 and R15, on daemons. B is away while the
/// thief removes it at C; C is away when the words are typed, so recovery
/// hears only B, warns, and is shown the roster from before the removal.
/// When C is back it adopts the recovery roster, still refuses B and
/// reports it; a second recovery, offered B by C's refusal, restores it.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate6_an_old_view_restores_no_one_a_member_saw_removed_until_a_second_recovery() {
    let root = scratch("g6o");
    let (mut a, mut b, mut c, pin, words) = founded_with_words(&root);
    let key_b = b.key();
    let stolen = stolen_operator_key(&a);
    a.halt(true);
    let port_b = b.listener().rsplit(':').next().unwrap().parse().unwrap();
    let port_c = c.listener().rsplit(':').next().unwrap().parse().unwrap();
    b.halt(false);
    let removal = forged(&proof_of(&c), &stolen, |r| {
        r.members.retain(|m| m.key != key_b);
        r.removed.push(key_b);
    });
    assert!(adopts(&c, &removal));
    c.halt(false);
    b.resume(port_b);
    let d = Daemon::start(&root.join("d-fresh"), "127.0.0.1", 0);
    let at_b = b.listener();
    // Enter at the history: the last change is the operator's own, so
    // nothing is undone, as after a loss.
    let typed = format!("{}\nfew\n\nyes\n", words.join(" "));
    let (ok, out, err) = koi_typed(
        &d,
        &[
            "--json", "certmesh", "recover", "--name", "d", "--at", &at_b,
        ],
        &typed,
    );
    assert!(ok, "{out}{err}");
    assert!(err.contains("Fewer than half"), "{err}");
    // Without the confirmation nothing is signed.
    let e = Daemon::start(&root.join("e-fresh"), "127.0.0.1", 0);
    let (ok, _, err) = koi_typed(
        &e,
        &["certmesh", "recover", "--name", "e", "--at", &at_b],
        &format!("{}\nno\n", words.join(" ")),
    );
    assert!(!ok && err.contains("Nothing was signed"), "{err}");
    drop(e);

    c.resume(port_c);
    wait_for(
        "C adopts the recovery roster",
        Duration::from_secs(30),
        || (epoch_of(&c) == 1).then_some(()),
    );
    assert!(held_proof(&c, &pin).roster.roster.member(&key_b).is_some());
    wait_for("C reports B", Duration::from_secs(10), || {
        attention_kinds(&c)
            .contains(&"removed-listed".to_string())
            .then_some(())
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        !c.peers().contains(&"b".to_string()),
        "C still refuses B: {:?}",
        c.peers()
    );

    // The second recovery hears C's refusal and restores B.
    let (ok, out, err) = koi_typed(
        &d,
        &[
            "--json",
            "certmesh",
            "recover",
            "--restore",
            "b",
            "--at",
            &c.listener(),
        ],
        &format!("{}\nyes\n", words.join(" ")),
    );
    assert!(ok, "second recovery: {out}{err}");
    let second: Value = serde_json::from_str(out.trim()).unwrap();
    eprintln!("second delivery: {}", second["delivery"]);
    wait_for("C accepts B", Duration::from_secs(30), || {
        (epoch_of(&c) == 2 && c.peers().contains(&"b".to_string())).then_some(())
    });
}

/// Gate 6 line 5 and R20, on daemons: the thief fills C's memory of
/// removals with keys nobody holds; C refuses the roster past its limit and
/// reports it, adopts the recovery roster, and holds it after a restart.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate6_a_member_whose_memory_the_thief_filled_takes_the_recovery_roster_and_keeps_it() {
    let root = scratch("g6m");
    let (mut a, b, mut c, pin, words) = founded_with_words(&root);
    let stolen = stolen_operator_key(&a);
    a.halt(true);
    let rounds = (koi_certmesh::chain::MAX_REMEMBERED / doc::MAX_REMOVED) as u64;
    let mut last = proof_of(&c);
    let mut refused = false;
    for round in 0..=rounds {
        let junk: Vec<KeyId> = (0..doc::MAX_REMOVED as u64)
            .map(|i| {
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&(round + 1).to_be_bytes());
                k[8..16].copy_from_slice(&i.to_be_bytes());
                k
            })
            .collect();
        let next = forged(&last, &stolen, |r| r.removed = junk);
        if adopts(&c, &next) {
            last = next;
        } else {
            refused = round == rounds;
            break;
        }
    }
    assert!(refused, "C refused the roster past its limit, and only it");
    assert!(attention_kinds(&c).contains(&"removal-limit".to_string()));
    let d = Daemon::start(&root.join("d-fresh"), "127.0.0.1", 0);
    let (ok, out, err) = koi_typed(
        &d,
        &[
            "--json",
            "certmesh",
            "recover",
            "--name",
            "d",
            "--at",
            &c.listener(),
            "--at",
            &b.listener(),
        ],
        // Two of the three listed answer: no warning to confirm. Enter at
        // the history undoes nothing.
        &format!("{}\n\nyes\n", words.join(" ")),
    );
    assert!(ok, "{out}{err}");
    wait_for("C on the recovery roster", Duration::from_secs(20), || {
        (epoch_of(&c) == 1).then_some(())
    });
    let held = held_proof(&c, &pin).roster;
    let port = c.listener().rsplit(':').next().unwrap().parse().unwrap();
    c.restart(false, port);
    let after = held_proof(&c, &pin).roster;
    assert_eq!(after.bytes, held.bytes, "still on it after a restart");
    eprintln!(
        "C after restart: epoch {}, {} removals remembered",
        after.roster.head.epoch,
        c.status()["removed"]
    );
}

/// Gate 6 lines 8 and 13 on daemons: words typed where no mesh they signed
/// answers sign nothing. A machine of a mesh founded with other words, and
/// a mesh that names these words' key with no roster they signed, get no
/// signature; no attempt is recorded and the words are nowhere after.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate6_words_sign_nothing_where_no_mesh_they_signed_answers() {
    let root = scratch("g6n");
    let (_a, b, _c, _pin, words) = founded_with_words(&root);
    let other_root = scratch("g6n2");
    let x = Daemon::start(&other_root.join("x"), "127.0.0.1", 0);
    let (_, other_words, _) = found(&x, &[]);

    // A mesh someone else founded, naming these words' key as its standby.
    let secret = koi_certmesh::words::Secret::from_words(&words.join(" ")).unwrap();
    let mut mesh = Mesh::new();
    let y = Daemon::start(&root.join("y"), "127.0.0.1", 0);
    let thief_root = generate();
    let mut genesis = roster_of(&mesh.genesis);
    genesis.authority.recovery = vec![
        RecoveryKey {
            role: RecoveryRole::Recovery,
            key: public(&thief_root),
        },
        RecoveryKey {
            role: RecoveryRole::Standby,
            key: secret.recovery_public().unwrap(),
        },
    ];
    genesis.normalize();
    mesh.genesis = doc::signed_roster(&genesis, &thief_root, Vec::new()).unwrap();
    let fake_pin = hash_of(&mesh.genesis);
    y.give_pin(&fake_pin, &[]);
    assert!(adopts(&y, std::slice::from_ref(&mesh.genesis)));

    let d = Daemon::start(&root.join("d-fresh"), "127.0.0.1", 0);
    for (at, what) in [
        (x.listener(), "another mesh"),
        (y.listener(), "a mesh naming the key"),
    ] {
        let (ok, out, err) = koi_typed(
            &d,
            &["certmesh", "recover", "--name", "d", "--at", &at],
            &format!("{}\nfew\nyes\n", words.join(" ")),
        );
        assert!(
            !ok && err.contains("Nothing was signed"),
            "{what}: {out}{err}"
        );
        eprintln!("{what}: {}", err.lines().last().unwrap_or(""));
    }
    // Other words at this mesh sign nothing either.
    let (ok, _, err) = koi_typed(
        &d,
        &["certmesh", "recover", "--name", "d", "--at", &b.listener()],
        &format!("{}\nfew\nyes\n", other_words.join(" ")),
    );
    assert!(!ok && err.contains("Nothing was signed"), "{err}");
    let prepared = authority(&d, json!({"op": "recover-prepare"}));
    assert_eq!(prepared["attempts"], json!({}), "no attempt recorded");
    assert_eq!(d.status()["pin"], Value::Null);
    eprintln!(
        "scan: {}",
        no_words_in(&[&d.dir, &y.dir, &x.dir], &[], &words)
    );
}

/// Gate 6 line 9 on daemons: with every other machine off and no secret at
/// hand, `koi certmesh leave` removes the machine key, the pin, the
/// checkpoint, the roster, the kept rosters and the remembered removals.
/// The machine then joins another mesh. The web root and the name rule
/// are Phase 7's (recorded).
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate6_leave_is_one_local_command_and_the_machine_joins_another_mesh() {
    let root = scratch("g6l");
    let (mut a, b, mut c, _pin, _words) = founded_with_words(&root);
    let old_key = b.key();
    a.halt(false);
    c.halt(false);
    let (ok, _, err) = koi_typed(&b, &["certmesh", "leave"], "");
    assert!(!ok, "refused without confirmation: {err}");
    let left = certmesh_json(&b, &["leave", "--yes"], "").expect("leave");
    eprintln!("left: {left}");
    let state = state_of(&b);
    for gone in [
        "roster-machine-key.p8",
        "roster-journal-v1.json",
        "roster-kept",
    ] {
        assert!(!state.join(gone).exists(), "{gone} remains");
    }
    let s = b.status();
    assert_eq!(s["pin"], Value::Null, "{s}");

    // Another mesh admits it.
    let other = scratch("g6l2");
    let x = Daemon::start(&other.join("x"), "127.0.0.1", 0);
    let (pin_x, _, _) = found(&x, &[]);
    b.give_pin(&unhex(&pin_x), &[x.listener()]);
    let new_key = b.key();
    assert_ne!(new_key, old_key, "a new machine key");
    let preview = authority(
        &x,
        json!({"op": "prepare", "change": {"admit": [{"name": "b", "key": doc::hex(&new_key)}]}}),
    );
    assert_eq!(authority(&x, confirmed(&preview))["approved"], true);
    wait_for("B on the other mesh", Duration::from_secs(20), || {
        (b.status()["pin"] == json!(pin_x) && b.status()["number"] == 1).then_some(())
    });
}

/// Gate 6 lines 10 to 12, R7, R17 and R18 on daemons. An operator computer
/// is added with the words and retired with them; the operator key alone
/// can do neither. An earlier recovery roster offered after a later one is
/// ignored. The words are replaced while C is away and takes a rival
/// replacement from the same roster: the pin stays, the report names C,
/// and a fresh computer recovers with the new words alone. The old words
/// then sign later rosters: every member holding the checkpoint refuses
/// them and reports it, as does a machine that joins with a string made
/// after the change.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate6_operators_change_only_with_the_words_and_replaced_words_are_refused() {
    use koi_certmesh::recovery;
    let root = scratch("g6w");
    let (mut a, mut b, mut c, pin, words) = founded_with_words(&root);
    let typed = |extra: &str| format!("{}\n{extra}", words.join(" "));
    let all_at = |list: &[&Daemon]| -> Vec<String> {
        list.iter()
            .flat_map(|d| ["--at".to_string(), d.listener()])
            .collect()
    };

    // B becomes an operator computer with the words.
    let mut args = vec!["--json", "certmesh", "operator", "add", "--name", "b"];
    let at = all_at(&[&a, &b, &c]);
    args.extend(at.iter().map(String::as_str));
    let (ok, out, err) = koi_typed(&b, &args, &typed("yes\n"));
    assert!(ok, "operator add: {out}{err}");
    wait_for("B is an operator", Duration::from_secs(20), || {
        (b.status()["operator_key"] == true && epoch_of(&c) == 1 && epoch_of(&a) == 1).then_some(())
    });
    let first_recovery = proof_of(&a);
    // An operator key alone can neither add nor retire one.
    let stolen = stolen_operator_key(&a);
    let now = proof_of(&c);
    let no_b = next_in_epoch_with(&now, &stolen, |r| {
        r.authority.operators.retain(|o| o.name != "b")
    });
    let extra = next_in_epoch_with(&now, &stolen, |r| {
        r.authority.operators.push(OperatorKey {
            key: public(&generate()),
            name: "thief".into(),
        })
    });
    assert!(!adopts(&c, &no_b), "an operator key cannot retire one");
    assert!(!adopts(&c, &extra), "an operator key cannot add one");
    assert!(
        adopts(&c, &next_in_epoch(&now, &stolen)),
        "but it signs rosters"
    );
    // ... and retired with them.
    let mut args = vec!["--json", "certmesh", "operator", "retire", "b"];
    args.extend(at.iter().map(String::as_str));
    let (ok, out, err) = koi_typed(&a, &args, &typed("yes\n"));
    assert!(ok, "operator retire: {out}{err}");
    wait_for("B retired everywhere", Duration::from_secs(20), || {
        (epoch_of(&c) == 2 && epoch_of(&b) == 2).then_some(())
    });
    // R7: the earlier recovery roster is ignored.
    assert!(!adopts(&c, &first_recovery));
    assert_eq!(epoch_of(&c), 2);

    // C is away and takes a rival replacement of the words.
    let base = held_proof(&a, &pin);
    let old_key = koi_certmesh::words::Secret::from_words(&words.join(" "))
        .unwrap()
        .recovery_key()
        .unwrap();
    let rival_root = generate();
    let rival = {
        let change = recovery::Change {
            recovery: Some(vec![RecoveryKey {
                role: RecoveryRole::Recovery,
                key: public(&rival_root),
            }]),
            number: 1,
            now_ms: now_ms(),
            ..recovery::Change::default()
        };
        let roster = recovery::build(&base, &[], &change).unwrap();
        let frame = recovery::sign(&roster, &old_key, Some(&rival_root)).unwrap();
        recovery::proof_of(&pin, &base, frame).unwrap()
    };
    let port_c = port_of(&c);
    c.halt(false);

    // The words are replaced on A.
    let at_ab = all_at(&[&a, &b]);
    let mut args = vec!["--json", "certmesh", "replace-words", "--mesh", "lab"];
    args.extend(at_ab.iter().map(String::as_str));
    let (new_words, replaced) = {
        use std::io::Write as _;
        let mut child = koi(&a, &args).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        writeln!(stdin, "{}", words.join(" ")).unwrap();
        // Two of three listed members answer: no confirmation asked.
        let sheet = read_until(&mut stdout, "can take over the mesh.\n");
        let (sheet_pin, new_words) = read_sheet(&sheet);
        assert_eq!(sheet_pin, doc::hex(&pin), "the pin is unchanged");
        for _ in 0..koi_certmesh::founding::TYPE_BACK {
            // Past the other prompts and the debug log, to "Type word N: ".
            let n: usize = loop {
                let said = read_until(&mut stderr, ": ");
                if let Some(Ok(n)) = said
                    .rsplit_once("Type word ")
                    .map(|(_, n)| n.trim_end_matches(": ").parse())
                {
                    break n;
                }
            };
            writeln!(stdin, "{}", new_words[n - 1]).unwrap();
        }
        drop(stdin);
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut stdout, &mut rest).unwrap();
        let mut said = String::new();
        std::io::Read::read_to_string(&mut stderr, &mut said).unwrap();
        assert!(child.wait().unwrap().success(), "replace-words: {said}");
        (
            new_words,
            serde_json::from_str::<Value>(rest.trim()).unwrap(),
        )
    };
    eprintln!("replace-words delivery: {}", replaced["delivery"]);
    let lacking: Vec<String> =
        serde_json::from_value(replaced["delivery"]["lacking_checkpoint"].clone()).unwrap();
    assert!(lacking.contains(&"c".to_string()), "{replaced}");
    assert_eq!(epoch_of(&b), 3);
    assert_eq!(a.status()["pin"], json!(doc::hex(&pin)));

    // C comes back while A and B are away, takes the rival, and keeps it
    // when they return (R18's limit); B never follows the rival.
    let (port_a, port_b) = (port_of(&a), port_of(&b));
    a.halt(false);
    b.halt(false);
    c.resume(port_c);
    assert!(adopts(&c, &rival), "C takes the rival first");
    a.resume(port_a);
    b.resume(port_b);
    std::thread::sleep(Duration::from_secs(5));
    let rival_key = public(&rival_root);
    let c_roster = roster_of(proof_of(&c).last().unwrap());
    assert_eq!(c_roster.head.epoch, 3);
    assert_eq!(
        c_roster.authority.recovery[0].key, rival_key,
        "C keeps the first"
    );
    assert!(
        !adopts(&b, &rival),
        "B holds the checkpoint and refuses the rival"
    );
    assert_eq!(epoch_of(&b), 3);
    eprintln!("A's recovery view: {}", a.get("/v1/certmesh/recovery"));

    // The old words start epoch 3 again with a higher number, then epoch 4
    // on it (R17).
    let base3 = held_proof(&b, &pin);
    let replay = {
        let mut starters = base3.starters.clone();
        starters.pop();
        let previous = koi_certmesh::chain::Proof {
            roster: starters.last().unwrap().clone(),
            starters,
        };
        let change = recovery::Change {
            number: 50,
            now_ms: now_ms(),
            ..recovery::Change::default()
        };
        let roster = recovery::build(&previous, &[], &change).unwrap();
        let frame = recovery::sign(&roster, &old_key, None).unwrap();
        recovery::proof_of(&pin, &previous, frame).unwrap()
    };
    let later = {
        let refs: Vec<&[u8]> = replay.iter().map(Vec::as_slice).collect();
        let previous = koi_certmesh::chain::Proof::verify(&pin, &refs).unwrap();
        let change = recovery::Change {
            number: 1,
            now_ms: now_ms(),
            ..recovery::Change::default()
        };
        let roster = recovery::build(&previous, &[], &change).unwrap();
        let frame = recovery::sign(&roster, &old_key, None).unwrap();
        recovery::proof_of(&pin, &previous, frame).unwrap()
    };
    for m in [&a, &b] {
        assert!(!adopts(m, &replay), "same epoch, higher number");
        assert!(!adopts(m, &later), "a later epoch");
        assert!(attention_kinds(m).contains(&"retired-recovery".to_string()));
    }
    // A machine given only the pin follows them: the recorded limit.
    let k = Daemon::start(&root.join("k"), "127.0.0.1", 0);
    k.give_pin(&pin, &[]);
    eprintln!(
        "a machine without the checkpoint follows the old words: {}",
        adopts(&k, &later)
    );
    drop(k);

    // A machine that joins with a string made after the change refuses them.
    let (ok, out, err) = koi_typed(&a, &["certmesh", "window", "open", "--hours", "1"], "yes\n");
    assert!(ok, "{out}{err}");
    let string = certmesh_json(&a, &["invite", "j", "--at", &a.listener()], "").unwrap()
        ["join_string"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        string.contains('/'),
        "the string carries the checkpoint: {string}"
    );
    let j = Daemon::start(&root.join("j"), "127.0.0.1", 0);
    certmesh_json(&j, &["join", "--name", "j"], &format!("{string}\n")).unwrap();
    assert!(!adopts(&j, &later) && !adopts(&j, &replay));
    eprintln!("j, joined with a string carrying the checkpoint, refuses both");

    // A fresh computer recovers with the new words alone.
    let f = Daemon::start(&root.join("f-fresh"), "127.0.0.1", 0);
    let (ok, out, err) = koi_typed(
        &f,
        &[
            "--json",
            "certmesh",
            "recover",
            "--name",
            "f",
            "--keep-operators",
            "--at",
            &b.listener(),
        ],
        &format!("{}\nfew\n\nyes\n", new_words.join(" ")),
    );
    assert!(ok, "the new words: {out}{err}");
    wait_for("B on epoch 4", Duration::from_secs(20), || {
        (epoch_of(&b) == 4).then_some(())
    });
    eprintln!(
        "scan: {}",
        no_words_in(&[&a.dir, &b.dir, &f.dir], &[], &new_words)
    );
}

/// Plan Phase 6's standby, on daemons: refused in manual mode; in
/// automatic mode the words make B the standby holder, and with A stolen B
/// recovers with its passphrase alone. Line by line it is no Gate 6 line;
/// it is the one path the standby takes end to end.
#[test]
#[ignore = "Certmesh runs only as Koi's service account: scripts/lab/certmesh-daemons.sh"]
fn gate6_a_standby_is_refused_in_manual_mode_and_recovers_with_its_passphrase() {
    let root = scratch("g6s");
    let (mut a, b, c, _pin, words) = founded_with_words(&root);
    let set_mode = |to: &str| {
        if a.status()["mode"] != to {
            let (ok, out, err) = koi_typed(&a, &["certmesh", "change", "--mode", to], "yes\n");
            assert!(ok, "{out}{err}");
        }
        wait_for("B in the mode", Duration::from_secs(20), || {
            (b.status()["mode"] == to).then_some(())
        });
    };
    let pass = "a passphrase for this test only";
    let at: Vec<String> = [&a, &b, &c]
        .iter()
        .flat_map(|d| ["--at".to_string(), d.listener()])
        .collect();
    let mut args = vec!["--json", "certmesh", "standby", "enable"];
    args.extend(at.iter().map(String::as_str));
    let typed = format!("{}\n{pass}\n{pass}\nyes\n", words.join(" "));

    set_mode("manual");
    let (ok, _, err) = koi_typed(&b, &args, &typed);
    assert!(!ok && err.contains("manual mode"), "{err}");
    set_mode("automatic");
    let (ok, out, err) = koi_typed(&b, &args, &typed);
    assert!(ok, "standby enable: {out}{err}");
    wait_for("C on the standby's epoch", Duration::from_secs(20), || {
        (epoch_of(&c) == 1).then_some(())
    });
    assert!(b.get("/v1/certmesh/recovery")["standby_held"] == true);

    // A is stolen; B recovers with the passphrase.
    a.halt(true);
    let (ok, _, err) = koi_typed(
        &b,
        &["certmesh", "recover", "--standby", "--at", &c.listener()],
        "not the passphrase\n",
    );
    assert!(!ok, "a wrong passphrase opens nothing: {err}");
    let (ok, out, err) = koi_typed(
        &b,
        &[
            "--json",
            "certmesh",
            "recover",
            "--standby",
            "--at",
            &c.listener(),
            "--at",
            &b.listener(),
        ],
        &format!("{pass}\n\nyes\n"),
    );
    assert!(ok, "standby recovery: {out}{err}");
    wait_for(
        "C on the standby's recovery",
        Duration::from_secs(20),
        || (epoch_of(&c) == 2).then_some(()),
    );
    let held = roster_of(proof_of(&c).last().unwrap());
    assert_eq!(held.authority.operators.len(), 1);
    assert_eq!(held.authority.operators[0].name, "b");
    assert!(b.status()["operator_key"] == true);
}
