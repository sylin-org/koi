//! Gate 6 in one process: machines on loopback TLS, the recovering side as
//! the command line runs it (a throwaway key, knocks only), clocks injected.
//! Every key is a test value from a fixed seed (`testkit`), and the words'
//! key is the testkit's recovery key.

use std::{
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

use super::*;
use crate::{
    chain::{Held, Outcome},
    document::{OperatorKey, RecoveryKey, RecoveryRole},
    links::Clock,
    node::{KEY_FILE, Node, Settings},
    testkit::{self, *},
};

const DAY: u64 = 24 * 60 * 60 * 1000;
const LIMIT: Duration = Duration::from_secs(10);

struct Machine {
    node: Arc<Node>,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.node.stop();
        if let Some(t) = self.task.take() {
            t.abort();
        }
        if let Some(l) = self.node.links() {
            l.stop();
        }
    }
}

impl Machine {
    fn at(&self) -> SocketAddr {
        self.node.address()
    }
    fn held(&self) -> Held {
        self.node.links().unwrap().trust.held()
    }
    fn epoch(&self) -> u64 {
        self.held().current().roster.head.epoch
    }
    fn accepts(&self, key: &KeyId) -> bool {
        self.node.verified().iter().any(|p| p.key == *key)
    }
}

fn clock_of(now: &Arc<AtomicU64>) -> Clock {
    let now = now.clone();
    Arc::new(move || now.load(Ordering::SeqCst))
}

async fn start(dir: &Path, key: &PqdsaKeyPair, pin: Hash, now: &Arc<AtomicU64>) -> Machine {
    if !dir.join(KEY_FILE).exists() {
        koi_crypto::private::private_state_folder(dir).unwrap();
        let pkcs8 = key.to_pkcs8v1().unwrap();
        koi_crypto::private::write_private(&dir.join(KEY_FILE), pkcs8.as_ref()).unwrap();
    }
    let settings = Settings {
        listen: "127.0.0.1:0".parse().unwrap(),
        hints: vec![],
        pin: Some(pin),
    };
    let node = Node::open(dir.to_owned(), settings, clock_of(now))
        .await
        .unwrap();
    let task = Some(tokio::spawn(node.clone().run()));
    Machine { node, task }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < LIMIT, "{what}: not within {LIMIT:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Machines 0 to 2 listed, none a keeper (so no stamp window), each told
/// the others' addresses.
struct Lab {
    mesh: Mesh,
    now: Arc<AtomicU64>,
    scratch: tempfile::TempDir,
    m: Vec<Machine>,
    r1: Vec<u8>,
}

fn plain(mesh: &Mesh, which: &[usize]) -> Vec<Member> {
    which
        .iter()
        .map(|i| testkit::member(id(&mesh.machines[*i]), &format!("m{i}"), 0))
        .collect()
}

async fn lab() -> Lab {
    let mesh = Mesh::new();
    let now = Arc::new(AtomicU64::new(T0 + 10));
    let scratch = tempfile::tempdir().unwrap();
    let r1 = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        plain(&mesh, &[0, 1, 2]),
        vec![],
        &mesh.operators[1],
    );
    let mut m = Vec::new();
    for i in 0..3 {
        let machine = start(
            &scratch.path().join(format!("m{i}")),
            &mesh.machines[i],
            mesh.pin,
            &now,
        )
        .await;
        machine
            .node
            .offer(&[mesh.genesis.clone(), r1.clone()], &[])
            .await
            .unwrap();
        m.push(machine);
    }
    for a in &m {
        for b in &m {
            if a.node.key() != b.node.key() {
                a.node.links().unwrap().tell(b.node.key(), b.at(), false);
            }
        }
    }
    let lab = Lab {
        mesh,
        now,
        scratch,
        m,
        r1,
    };
    lab.all_joined().await;
    lab
}

impl Lab {
    fn at(&self, which: &[usize]) -> Vec<SocketAddr> {
        which.iter().map(|i| self.m[*i].at()).collect()
    }
    fn key(&self, i: usize) -> KeyId {
        id(&self.mesh.machines[i])
    }
    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
    async fn all_joined(&self) {
        until("every machine accepts every other", || {
            (0..self.m.len())
                .all(|a| (0..self.m.len()).all(|b| a == b || self.m[a].accepts(&self.key(b))))
        })
        .await;
    }
    fn words(&self) -> [Holder<'_>; 1] {
        [Holder {
            key: &self.mesh.recovery,
            pin: None,
        }]
    }
    /// What recovery gathers from `which`.
    async fn gather(&self, which: &[usize]) -> Gathered {
        let shown = Recoverer::new()
            .unwrap()
            .ask_all(&self.at(which), &self.words(), None, LIMIT)
            .await;
        gather(&[id(&self.mesh.recovery)], None, &shown).unwrap()
    }
    /// Signs `change` on `g` with the words and delivers it to every
    /// machine; returns the proof and the report.
    async fn recover(&self, g: &Gathered, change: &Change) -> (Vec<Vec<u8>>, Vec<Delivered>) {
        let roster = build(&g.newest, &g.history(), change).unwrap();
        let frame = super::sign(&roster, &self.mesh.recovery, None).unwrap();
        let hash = doc::roster_hash(&roster.encode());
        let proof = proof_of(&g.pin, &g.newest, frame).unwrap();
        let shown = Recoverer::new()
            .unwrap()
            .ask_all(
                &self.at(&(0..self.m.len()).collect::<Vec<_>>()),
                &self.words(),
                Some(&proof),
                LIMIT,
            )
            .await;
        (proof, delivered(&hash, &shown))
    }
    /// A roster the thief's operator key signs on `previous`.
    fn stolen(
        &self,
        previous: &[u8],
        number: u64,
        members: &[usize],
        removed: Vec<KeyId>,
    ) -> Vec<u8> {
        self.mesh.successor(
            &self.mesh.genesis,
            previous,
            number,
            plain(&self.mesh, members),
            removed,
            &self.mesh.operators[0],
        )
    }
}

fn change(number: u64, now: u64) -> Change {
    Change {
        number,
        now_ms: now,
        ..Change::default()
    }
}

fn kinds(m: &Machine, key: KeyId, now: u64) -> Vec<String> {
    let links = m.node.links().unwrap();
    crate::attention::of(key, &links, None, now)
        .into_iter()
        .map(|i| i.kind)
        .collect()
}

/// Gate 6 lines 2, 3 and 7; R5, R14, R7, L2 and L11. Before the theft,
/// recovery that hears one of three members warns. Two days later a thief
/// with the operator key removes every other machine, admits one of its
/// own, and keeps signing while the owner recovers. The words find the
/// mesh through knocks, the history shows the last roster the owner made,
/// and undoing every change after it restores both machines and drops the
/// thief's; one recovery does it and replaces the operator key. Every
/// member ends on the recovery roster and accepts every restored machine,
/// no step was taken on any of them, and the thief's later rosters are
/// ignored everywhere. An earlier recovery roster replayed is ignored too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_recovery_restores_every_machine_a_thief_removed_while_the_thief_keeps_signing() {
    let lab = lab().await;
    assert!(lab.gather(&[0]).await.few_answered(), "1 of 3 answered");
    assert!(!lab.gather(&[0, 1]).await.few_answered());

    // The theft, two days on.
    let before_theft = lab.now() + DAY;
    lab.now.fetch_add(2 * DAY, Ordering::SeqCst);
    let (k1, k2) = (lab.key(1), lab.key(2));
    let intruder = testkit::member(id(&seeded(0x66)), "intruder", 0);
    let with_intruder = |mesh: &Mesh| {
        let mut m = plain(mesh, &[0]);
        m.push(intruder.clone());
        m
    };
    let first = lab.mesh.successor(
        &lab.mesh.genesis,
        &lab.r1,
        2,
        with_intruder(&lab.mesh),
        vec![k1, k2],
        &lab.mesh.operators[0],
    );
    for m in &lab.m {
        m.node
            .offer(&[lab.mesh.genesis.clone(), first.clone()], &[])
            .await
            .unwrap();
    }
    until("m0 refuses the other two", || {
        !lab.m[0].accepts(&k1) && !lab.m[0].accepts(&k2)
    })
    .await;
    // The thief keeps signing, every 20 ms, to every machine.
    let stop = Arc::new(AtomicBool::new(false));
    let thief = {
        let stop = stop.clone();
        let nodes: Vec<Arc<Node>> = lab.m.iter().map(|m| m.node.clone()).collect();
        let mesh = Mesh::new();
        let mut previous = first.clone();
        let listed = with_intruder(&mesh);
        tokio::spawn(async move {
            let mut n = 3;
            while !stop.load(Ordering::SeqCst) {
                let next = mesh.successor(
                    &mesh.genesis,
                    &previous,
                    n,
                    listed.clone(),
                    vec![],
                    &mesh.operators[0],
                );
                for node in &nodes {
                    let _ = node.offer(&[mesh.genesis.clone(), next.clone()], &[]).await;
                }
                previous = next;
                n += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            previous
        })
    };

    let g = lab.gather(&[0, 1, 2]).await;
    let since = g
        .as_of(before_theft)
        .expect("a roster kept from before the theft");
    assert_eq!(since.hash, hash_of(&lab.r1));
    // The history, oldest first, holds the owner's last roster and ends
    // with the newest the thief signed.
    let history = g.history();
    assert!(history.windows(2).all(|w| w[0].rank < w[1].rank));
    assert_eq!(history.last().unwrap().hash, g.newest.roster.hash);
    let last_good = history
        .iter()
        .find(|v| v.hash == hash_of(&lab.r1))
        .expect("the owner's last roster is in the history");
    let (restore, drop) = g.undo_after(last_good, &lab.key(0));
    let names: Vec<&str> = restore.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"m1") && names.contains(&"m2"), "{names:?}");
    assert_eq!(drop, vec![intruder.key], "the thief's machine is dropped");
    let mut c = change(next_number(0, None), lab.now());
    c.restore = restore;
    c.drop = drop;
    c.operators = Some(vec![OperatorKey {
        key: public(&seeded(0x23)),
        name: "new-laptop".into(),
    }]);
    let (proof, report) = lab.recover(&g, &c).await;
    assert_eq!(report.len(), 3);
    assert!(
        report.iter().all(|d| d.holds && d.refuses.is_empty()),
        "{report:?}"
    );
    lab.all_joined().await;
    stop.store(true, Ordering::SeqCst);
    let last = thief.await.unwrap();
    for m in &lab.m {
        assert_eq!(m.epoch(), 1);
        let later = lab.stolen(&last, 10_000, &[0], vec![k1, k2]);
        let offered = m
            .node
            .offer(&[lab.mesh.genesis.clone(), later], &[])
            .await
            .unwrap();
        assert_eq!(
            offered,
            Outcome::Ignored,
            "the old key is refused afterwards"
        );
    }

    // R7: a later recovery, then the earlier one replayed.
    let g2 = lab.gather(&[0, 1, 2]).await;
    let (_, report) = lab.recover(&g2, &change(0, lab.now())).await;
    assert!(report.iter().all(|d| d.holds));
    for m in &lab.m {
        assert_eq!(m.node.offer(&proof, &[]).await.unwrap(), Outcome::Ignored);
        assert_eq!(m.epoch(), 2);
    }
}

/// Gate 6 line 4 and R15, and line 6 and R6. Recovery is prepared from what
/// it gathered before the thief told m2 to refuse m1: m2 adopts the
/// recovery roster, still refuses m1, and the delivery report names it; one
/// more roster from the words restores m1. Then the owner removes m1 with
/// the new operator key, and a recovery prepared from the roster before
/// that removal brings m1 back nowhere: the report names the conflict, and
/// a second recovery that drops m1 converges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_told_to_refuse_before_recovery_reports_it_and_an_old_roster_brings_no_one_back() {
    let lab = lab().await;
    let k1 = lab.key(1);
    let before = lab.gather(&[0, 1, 2]).await;
    let removes = lab.stolen(&lab.r1, 2, &[0, 2], vec![k1]);
    lab.m[2]
        .node
        .offer(&[lab.mesh.genesis.clone(), removes], &[])
        .await
        .unwrap();
    until("m2 refuses m1", || !lab.m[2].accepts(&k1)).await;

    let new_operator = seeded(0x23);
    let mut c = change(0, lab.now());
    c.operators = Some(vec![OperatorKey {
        key: public(&new_operator),
        name: "new-laptop".into(),
    }]);
    let (_, report) = lab.recover(&before, &c).await;
    assert!(report.iter().all(|d| d.holds), "{report:?}");
    let m2 = report.iter().find(|d| d.member == lab.key(2)).unwrap();
    assert_eq!(
        m2.refuses,
        vec![k1],
        "the report names the machine m2 refuses"
    );
    assert!(!lab.m[2].accepts(&k1));
    assert!(kinds(&lab.m[2], lab.key(2), lab.now()).contains(&"removed-listed".to_owned()));
    // One more roster signed with the words restores it.
    let g = lab.gather(&[0, 1, 2]).await;
    let mut c = change(0, lab.now());
    c.restore = g.restorable(None);
    assert_eq!(
        c.restore.iter().map(|m| m.key).collect::<Vec<_>>(),
        vec![k1]
    );
    let (_, report) = lab.recover(&g, &c).await;
    assert!(
        report.iter().all(|d| d.holds && d.refuses.is_empty()),
        "{report:?}"
    );
    lab.all_joined().await;

    // R6: a recovery prepared now; then the owner removes m1.
    let old = lab.gather(&[0, 1, 2]).await;
    let held = lab.m[0].held();
    let anchor = held.proof.starters.last().unwrap().bytes.to_vec();
    let removal = lab.mesh.successor(
        &anchor,
        &held.current().bytes,
        held.current().roster.head.number + 1,
        plain(&lab.mesh, &[0, 2]),
        vec![k1],
        &new_operator,
    );
    let mut frames: Vec<Vec<u8>> = held.proof.frames().iter().map(|f| f.to_vec()).collect();
    frames.push(removal);
    for i in [0, 2] {
        lab.m[i].node.offer(&frames, &[]).await.unwrap();
    }
    until("m0 and m2 refuse m1", || {
        !lab.m[0].accepts(&k1) && !lab.m[2].accepts(&k1)
    })
    .await;
    let (_, report) = lab.recover(&old, &change(0, lab.now())).await;
    for i in [0, 2] {
        let d = report.iter().find(|d| d.member == lab.key(i)).unwrap();
        assert!(d.holds && d.refuses == vec![k1], "{d:?}");
        assert!(!lab.m[i].accepts(&k1), "no removed machine comes back");
    }
    let g = lab.gather(&[0, 1, 2]).await;
    let mut c = change(0, lab.now());
    c.drop = g.refused.keys().copied().collect();
    assert_eq!(c.drop, vec![k1]);
    let (_, report) = lab.recover(&g, &c).await;
    assert!(
        report
            .iter()
            .filter(|d| d.member != k1)
            .all(|d| d.holds && d.refuses.is_empty()),
        "{report:?}"
    );
}

/// Gate 6 line 5 and R20: the thief fills m0's memory of removals with keys
/// nobody holds. m0 refuses the roster that would pass its limit and says
/// so; it adopts the recovery roster, forgets what it neither lists nor
/// carries, and is still on it after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_memory_the_thief_filled_adopts_the_recovery_roster_and_keeps_it() {
    let mut lab = lab().await;
    let junk = |round: u64| -> Vec<KeyId> {
        (0..doc::MAX_REMOVED as u64)
            .map(|i| {
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&(round + 1).to_be_bytes());
                k[8..16].copy_from_slice(&i.to_be_bytes());
                k
            })
            .collect()
    };
    let rounds = (chain::MAX_REMEMBERED / doc::MAX_REMOVED) as u64;
    let mut previous = lab.r1.clone();
    for round in 0..=rounds {
        let next = lab.stolen(&previous, 2 + round, &[0, 1, 2], junk(round));
        let offered = lab.m[0]
            .node
            .offer(&[lab.mesh.genesis.clone(), next.clone()], &[])
            .await;
        if round < rounds {
            offered.unwrap();
            previous = next;
        } else {
            assert!(offered.unwrap_err().to_string().contains("removal-limit"));
        }
    }
    assert!(kinds(&lab.m[0], lab.key(0), lab.now()).contains(&"removal-limit".to_owned()));
    let g = lab.gather(&[0]).await;
    let (proof, report) = lab.recover(&g, &change(0, lab.now())).await;
    let m0 = report.iter().find(|d| d.member == lab.key(0)).unwrap();
    assert!(m0.holds, "{report:?}");
    assert_eq!(
        lab.m[0].held().removed.len(),
        doc::MAX_REMOVED,
        "only what the recovery roster carries"
    );
    let dir = lab.scratch.path().join("m0");
    drop(lab.m.remove(0));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let again = start(&dir, &lab.mesh.machines[0], lab.mesh.pin, &lab.now).await;
    assert_eq!(
        again.held().current().bytes.to_vec(),
        *proof.last().unwrap()
    );
}

/// Gate 6 lines 8 and 13, and L8: the words find no mesh where none holds a
/// roster they signed. A machine of another mesh, and a mesh that names
/// the words' key (as a standby) with no roster they signed, get no
/// signature: the evidence each encrypts for the key is checked first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_sign_nothing_where_no_roster_they_signed_is_held() {
    let lab = lab().await;
    let other = seeded(0x77);
    let answer = Recoverer::new()
        .unwrap()
        .ask(
            lab.m[0].at(),
            &[Holder {
                key: &other,
                pin: None,
            }],
            None,
        )
        .await
        .unwrap();
    assert!(matches!(answer, Answer::NotNamed));

    // A mesh someone else founded that names the words' key.
    let thief_root = seeded(0x78);
    let mut fake = roster(
        genesis_head(T0),
        authority(&thief_root, &[&lab.mesh.operators[1]]),
        vec![testkit::member(id(&lab.mesh.machines[3]), "m3", 0)],
        vec![],
    );
    fake.authority.recovery.push(RecoveryKey {
        role: RecoveryRole::Standby,
        key: public(&lab.mesh.recovery),
    });
    fake.normalize();
    let genesis = testkit::sign(&fake, &thief_root);
    let scratch = tempfile::tempdir().unwrap();
    let m3 = start(
        &scratch.path().join("m3"),
        &lab.mesh.machines[3],
        hash_of(&genesis),
        &lab.now,
    )
    .await;
    m3.node.offer(&[genesis], &[]).await.unwrap();
    let answer = Recoverer::new()
        .unwrap()
        .ask(m3.at(), &lab.words(), None)
        .await
        .unwrap();
    assert!(
        matches!(answer, Answer::NotNamed),
        "no signature for a mesh that only names the key"
    );
    let none = gather(&[id(&lab.mesh.recovery)], None, &[]);
    assert!(none.unwrap_err().to_string().contains("Nothing was signed"));
}

/// Gate 6 lines 11 and 12; R17, R18 and L10. The words are replaced: the
/// old and new keys both sign, the pin stays, and the report names the
/// member that lacks the checkpoint (m2, which took a rival replacement
/// from the same roster first and keeps it). A fresh computer recovers with
/// the new words alone. The old words then start the next epoch again with
/// a higher number, and a later one on it: every member that holds the
/// checkpoint refuses both and says so, and so does a machine whose join
/// string carries the checkpoint. A machine without it follows them: the
/// recorded limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_words_are_refused_wherever_the_checkpoint_reached() {
    let mut lab = lab().await;
    let g = lab.gather(&[0, 1, 2]).await;
    let (new_words, rival_words) = (seeded(0x12), seeded(0x13));
    let replace = |root: &PqdsaKeyPair| {
        let mut c = change(0, lab.now());
        c.recovery = Some(vec![RecoveryKey {
            role: RecoveryRole::Recovery,
            key: public(root),
        }]);
        let roster = build(&g.newest, &g.history(), &c).unwrap();
        let frame = super::sign(&roster, &lab.mesh.recovery, Some(root)).unwrap();
        proof_of(&g.pin, &g.newest, frame).unwrap()
    };
    let (rival, ours) = (replace(&rival_words), replace(&new_words));
    // m2 is away while the words are replaced.
    let m2_dir = lab.scratch.path().join("m2");
    drop(lab.m.remove(2));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let checkpoint = hash_of(ours.last().unwrap());
    let new_roster =
        doc::Roster::parse(doc::Envelope::split(ours.last().unwrap()).unwrap().body).unwrap();
    let shown = Recoverer::new()
        .unwrap()
        .ask_all(
            &lab.at(&[0, 1]),
            &[
                Holder {
                    key: &lab.mesh.recovery,
                    pin: None,
                },
                Holder {
                    key: &new_words,
                    pin: None,
                },
            ],
            Some(&ours),
            LIMIT,
        )
        .await;
    let report = delivered(&checkpoint, &shown);
    assert_eq!(
        not_holding(&new_roster, &report),
        vec![lab.key(2)],
        "{report:?}"
    );
    // It comes back holding a rival replacement from the same roster.
    let node = Node::open(
        m2_dir,
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            hints: vec![],
            pin: Some(lab.mesh.pin),
        },
        clock_of(&lab.now),
    )
    .await
    .unwrap();
    node.offer(&rival, &[]).await.unwrap();
    let task = Some(tokio::spawn(node.clone().run()));
    for i in [0, 1] {
        node.links().unwrap().tell(lab.key(i), lab.m[i].at(), false);
    }
    lab.m.push(Machine { node, task });
    for m in &lab.m {
        assert_eq!(m.held().pin, lab.mesh.pin, "the pin is unchanged");
    }
    let links = lab.m[0].node.links().unwrap();
    until("m0 says m2 lacks the checkpoint", || {
        crate::attention::lacks_checkpoint(&links.trust.held(), &links.links()) == vec![lab.key(2)]
    })
    .await;

    // A fresh computer, with the new words alone.
    let fresh = Recoverer::new()
        .unwrap()
        .ask_all(
            &lab.at(&[0, 1]),
            &[Holder {
                key: &new_words,
                pin: None,
            }],
            None,
            LIMIT,
        )
        .await;
    let g2 = gather(&[id(&new_words)], None, &fresh).unwrap();
    assert_eq!(g2.pin, lab.mesh.pin);
    assert_eq!(g2.newest.roster.hash, checkpoint);

    // The old words start epoch 1 again, higher, then epoch 2 on it.
    let mut c = change(5, lab.now());
    c.drop = vec![lab.key(1)];
    let again = build(&g.newest, &g.history(), &c).unwrap();
    let again = proof_of(
        &g.pin,
        &g.newest,
        super::sign(&again, &lab.mesh.recovery, None).unwrap(),
    )
    .unwrap();
    let base = Proof::verify(&g.pin, &again.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap();
    let later = build(&base, &[], &change(0, lab.now())).unwrap();
    let later = proof_of(
        &g.pin,
        &base,
        super::sign(&later, &lab.mesh.recovery, None).unwrap(),
    )
    .unwrap();
    for i in [0, 1] {
        for offer in [&again, &later] {
            let e = lab.m[i].node.offer(offer, &[]).await.unwrap_err();
            assert!(e.to_string().contains("retired-recovery"), "{e}");
        }
        assert!(kinds(&lab.m[i], lab.key(i), lab.now()).contains(&"retired-recovery".to_owned()));
    }
    // A machine whose join string, made after the change, carries it.
    let refs: Vec<&[u8]> = later.iter().map(Vec::as_slice).collect();
    let joining = Held::joining(lab.mesh.pin, &lab.mesh.genesis, Some(checkpoint)).unwrap();
    assert!(
        joining
            .judge(&refs)
            .unwrap_err()
            .to_string()
            .contains("retired-recovery")
    );
    // The limit: a machine without the checkpoint follows the old words.
    let without = Held::joining(lab.mesh.pin, &lab.mesh.genesis, None).unwrap();
    assert!(without.judge(&refs).is_ok());
}

/// Gate 6 line 10: an operator computer is added with the words and later
/// retired with them; an operator key alone can do neither.
#[test]
fn only_the_words_add_or_retire_an_operator_computer() {
    let mesh = Mesh::new();
    let mut held = Held::found(mesh.pin, &mesh.genesis).unwrap();
    let desk = seeded(0x24);
    let desk_key = OperatorKey {
        key: public(&desk),
        name: "desk".into(),
    };
    // An operator key alone: its roster changes who may approve.
    let mut alone = held.current().roster.clone();
    alone.head = linked_head(0, 1, T0 + 1, mesh.pin, mesh.pin, mesh.pin);
    alone.authority.operators.push(desk_key.clone());
    alone.normalize();
    let e = held
        .offer(&[&mesh.genesis, &testkit::sign(&alone, &mesh.operators[0])])
        .unwrap_err();
    assert_eq!(e.to_string(), "authority-changed");
    // With the words.
    let mut c = change(0, T0 + 2);
    let mut operators = held.current().roster.authority.operators.clone();
    operators.push(desk_key);
    c.operators = Some(operators);
    let added = super::sign(&build(&held.proof, &[], &c).unwrap(), &mesh.recovery, None).unwrap();
    let frames = proof_of(&mesh.pin, &held.proof, added).unwrap();
    held.offer(&frames.iter().map(Vec::as_slice).collect::<Vec<_>>())
        .unwrap();
    assert_eq!(held.current().roster.authority.operators.len(), 3);
    // The desk retires the others with its operator key alone: refused.
    let anchor = held.current().hash;
    let mut retire = held.current().roster.clone();
    retire.head = linked_head(1, 2, T0 + 3, mesh.pin, anchor, anchor);
    retire.authority.operators.retain(|o| o.name == "desk");
    retire.normalize();
    let e = held
        .offer(&[&mesh.genesis, &frames[1], &testkit::sign(&retire, &desk)])
        .unwrap_err();
    assert_eq!(e.to_string(), "authority-changed");
    // With the words: the other two retire, and their keys sign nothing.
    let mut c = change(0, T0 + 4);
    c.operators = Some(vec![OperatorKey {
        key: public(&desk),
        name: "desk".into(),
    }]);
    let retired = super::sign(&build(&held.proof, &[], &c).unwrap(), &mesh.recovery, None).unwrap();
    let frames = proof_of(&mesh.pin, &held.proof, retired).unwrap();
    held.offer(&frames.iter().map(Vec::as_slice).collect::<Vec<_>>())
        .unwrap();
    assert_eq!(held.current().roster.authority.operators.len(), 1);
    let anchor = held.current().hash;
    let mut by_old = held.current().roster.clone();
    let next = by_old.head.number + 1;
    by_old.head = linked_head(2, next, T0 + 5, mesh.pin, anchor, anchor);
    let mut offered = frames.clone();
    offered.push(testkit::sign(&by_old, &mesh.operators[0]));
    let e = held
        .offer(&offered.iter().map(Vec::as_slice).collect::<Vec<_>>())
        .unwrap_err();
    assert_eq!(e.to_string(), "signer");
}

/// Review M2: a removal any roster shown made stays a removal. The owner
/// removes stolen m2; a thief with the operator key then lists m2 again and
/// forgets the removal. Recovery on the thief's roster removes m2 again
/// unless the operator restores it.
/// A restore an earlier recovery signed holds: an epoch start that restored
/// m2 ends the old removal.
#[test]
fn a_removal_any_roster_shown_made_outlives_a_newer_roster_that_lists_the_key_again() {
    let mesh = Mesh::new();
    let now = T0 + 10;
    let k2 = id(&mesh.machines[2]);
    let m2 = plain(&mesh, &[2]).remove(0);
    let verify = |frames: &[&[u8]]| Proof::verify(&mesh.pin, frames).unwrap();
    let g = &mesh.genesis;
    let r1 = mesh.successor(
        g,
        g,
        1,
        plain(&mesh, &[0, 1, 2]),
        vec![],
        &mesh.operators[1],
    );
    let r2 = mesh.successor(
        g,
        &r1,
        2,
        plain(&mesh, &[0, 1]),
        vec![k2],
        &mesh.operators[1],
    );
    let thief = mesh.successor(
        g,
        &r2,
        3,
        plain(&mesh, &[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    );
    let (p1, p2, newest) = (verify(&[g, &r1]), verify(&[g, &r2]), verify(&[g, &thief]));
    let shown = [&p1.roster, &p2.roster, &newest.roster];

    let roster = build(&newest, &shown, &change(0, now)).unwrap();
    assert!(roster.member(&k2).is_none() && roster.removed.contains(&k2));
    let mut restoring = change(0, now);
    restoring.restore = vec![m2.clone()];
    let roster = build(&newest, &shown, &restoring).unwrap();
    assert!(roster.member(&k2).is_some() && !roster.removed.contains(&k2));

    // An earlier recovery on the owner's roster restored m2.
    let frame = super::sign(
        &build(&p2, &[&p1.roster, &p2.roster], &restoring).unwrap(),
        &mesh.recovery,
        None,
    )
    .unwrap();
    let frames = proof_of(&mesh.pin, &p2, frame).unwrap();
    let restored = verify(&frames.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let shown = [&p1.roster, &p2.roster, &restored.roster];
    let roster = build(&restored, &shown, &change(0, now)).unwrap();
    assert!(roster.member(&k2).is_some() && !roster.removed.contains(&k2));
}

/// Review: a kept roster's date is the latest any member gives it. One
/// member that backdates the thief's roster does not make it the roster as
/// of a date before the theft.
#[test]
fn one_member_cannot_backdate_a_kept_roster() {
    let mesh = Mesh::new();
    let g = &mesh.genesis;
    let all = || plain(&mesh, &[0, 1, 2]);
    let r1 = mesh.successor(g, g, 1, all(), vec![], &mesh.operators[1]);
    let thief = mesh.successor(g, &r1, 2, all(), vec![], &mesh.operators[0]);
    let (kept_at, stolen_at) = (T0 + 10, T0 + 1000);
    let show = |i: u8, thief_at: u64| Shown {
        at: std::net::SocketAddr::from(([192, 0, 2, i + 1], 1)),
        member: id(&mesh.machines[i as usize]),
        proof: vec![g.clone(), thief.clone()],
        kept: vec![(kept_at, r1.clone()), (thief_at, thief.clone())],
        refuses: vec![],
    };
    let shown = [show(0, stolen_at), show(1, stolen_at), show(2, T0)];
    let gathered = gather(&[id(&mesh.recovery)], None, &shown).unwrap();
    assert_eq!(gathered.as_of(kept_at + 1).unwrap().hash, hash_of(&r1));
    assert_eq!(gathered.as_of(stolen_at).unwrap().hash, hash_of(&thief));
}

/// Review H3: what a member says it refuses is a claim. A member that
/// claims to refuse a listed machine no signed roster removed brings it
/// back nowhere: the newest picked undoes nothing, nothing is restorable,
/// and the claim is only shown. A machine both restored and dropped is
/// refused rather than restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_claim_restores_nothing_and_a_dropped_machine_stays_dropped() {
    let lab = lab().await;
    let k1 = lab.key(1);
    let mut g = lab.gather(&[0, 1, 2]).await;
    assert!(g.newest.roster.roster.member(&k1).is_some());
    g.refused.entry(k1).or_default().insert(lab.key(2));
    let newest = g.history().last().copied().unwrap().clone();
    assert_eq!(newest.hash, g.newest.roster.hash);
    let (restore, drop) = g.undo_after(&newest, &lab.key(0));
    assert!(
        restore.is_empty() && drop.is_empty(),
        "{restore:?} {drop:?}"
    );
    assert!(g.restorable(None).is_empty());
    assert_eq!(g.claims(None), vec![k1]);

    let mut c = change(0, lab.now());
    c.drop = vec![k1];
    c.restore = g
        .newest
        .roster
        .roster
        .members
        .iter()
        .filter(|m| m.key == k1)
        .cloned()
        .collect();
    let e = build(&g.newest, &g.history(), &c).unwrap_err();
    assert!(e.to_string().contains("both restored and dropped"), "{e}");
}
