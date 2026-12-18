//! Gate 2 (plan Phase 2): real `koi` daemons hold a hand-built roster.
//!
//! Every daemon is a private child process with a throwaway data folder, its
//! HTTP port and its peer port both OS-assigned on loopback, and every other
//! capability off: nothing is announced, nothing listens beyond loopback and
//! nothing on the host changes. The roster is built here from keys generated
//! for the test and given to the daemons through the provisional
//! `/v1/certmesh` surface, as the trial's Gate 2 harness did.
//!
//! Tests marked `#[ignore]` run longer than about 30 seconds and run at the
//! gate: `cargo test -p koi-net --test certmesh_daemons -- --ignored`.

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

fn scratch(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "koi-certmesh-{}-{nanos}-{n}-{name}",
        std::process::id()
    ));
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
            .env("KOI_DATA_DIR", dir.join("data"))
            .env("XDG_RUNTIME_DIR", dir)
            .env("ProgramData", dir)
            .env("KOI_NO_CREDENTIAL_STORE", "1")
            .env("KOI_LOG", "warn")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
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

    fn give_pin(&self, pin: &Hash, hints: &[String]) -> Value {
        self.post(
            "/v1/certmesh/pin",
            json!({"pin": doc::hex(pin), "hints": hints}),
        )
        .expect("pin")
    }

    fn offer(&self, proof: &[Vec<u8>]) -> Value {
        let b64 = base64::engine::general_purpose::STANDARD;
        self.post(
            "/v1/certmesh/offer",
            json!({"proof": proof.iter().map(|f| b64.encode(f)).collect::<Vec<_>>()}),
        )
        .expect("offer")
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
        *self = Self::start_with(&self.dir.clone(), &bind, port, self.mdns);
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
/// On Windows a call to a closed loopback port takes about two seconds to
/// fail; a C call that joins while A's call is still in flight rightly
/// proves nothing, so C stops and returns until both links say it (at most
/// three rounds).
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
    let mut found = None;
    for round in 1..=3 {
        std::thread::sleep(Duration::from_secs(6));
        c.resume(port_c);
        let deadline = Instant::now() + Duration::from_secs(20);
        while found.is_none() && Instant::now() < deadline {
            let s = c.status();
            let links = s["links"].as_array().unwrap();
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

/// The owner's LAN trial: makes the mesh `scripts/lab/certmesh-lan.sh`
/// gives the daemons on two real machines. `KOI_LAB_OUT` is a folder. This
/// writes `pin.hex` first, then waits up to ten minutes for `keys.txt`:
/// three keys in hex, comma-separated, the keeper and the leaver (both on
/// the first machine) and the follower (on the second), which the daemons
/// show once they hold the pin. It then writes `add.json` (all three
/// listed) and `remove.json` (the leaver removed), each a body for
/// `POST /v1/certmesh/offer`. The signing keys exist only in this process.
#[test]
#[ignore = "owner's LAN kit: scripts/lab/certmesh-lan.sh"]
fn lab_write_lan_trial_documents() {
    let Ok(out) = std::env::var("KOI_LAB_OUT") else {
        eprintln!("skipped: set KOI_LAB_OUT");
        return;
    };
    let out = PathBuf::from(out);
    std::fs::create_dir_all(&out).unwrap();
    let mut mesh = Mesh::new();
    std::fs::write(out.join("pin.hex"), doc::hex(&mesh.pin)).unwrap();
    let keys = wait_for("keys.txt", Duration::from_secs(600), || {
        let text = std::fs::read_to_string(out.join("keys.txt")).ok()?;
        let keys: Vec<KeyId> = text
            .trim()
            .split(',')
            .filter(|k| k.trim().len() == 64)
            .map(|k| unhex(k.trim()))
            .collect();
        (keys.len() == 3).then_some(keys)
    });
    let b64 = base64::engine::general_purpose::STANDARD;
    let body = |proof: Vec<Vec<u8>>| {
        json!({"proof": proof.iter().map(|f| b64.encode(f)).collect::<Vec<_>>()}).to_string()
    };
    let all = [
        (keys[0], "keeper", true),
        (keys[1], "leaver", false),
        (keys[2], "follower", false),
    ];
    let kept = [all[0], all[2]];
    let add = body(mesh.next(&all, &[]));
    let remove = body(mesh.next(&kept, &[keys[1]]));
    std::fs::write(out.join("remove.json"), remove).unwrap();
    // Written last: the script waits for it.
    std::fs::write(out.join("add.json"), add).unwrap();
}
