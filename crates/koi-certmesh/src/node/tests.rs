//! A whole machine in one process: its key and journal across restarts and
//! crashes, its keeper stamps, its state and the list applications read.
//! Machines talk over loopback TLS; the clock is injected.

use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use super::*;
use crate::{
    chain,
    document::{self, MAX_MEMBERS, STAMP_FRAME},
    journal::JOURNAL_BYTES,
    testkit::{self, *},
};

fn clock_of(now: &Arc<AtomicU64>) -> Clock {
    let now = now.clone();
    Arc::new(move || now.load(Ordering::SeqCst))
}

/// Puts a test machine key where the machine looks for its own, so the
/// testkit's rosters can list it. Test values from fixed seeds.
fn plant_key(dir: &Path, key: &PqdsaKeyPair) {
    koi_crypto::private::private_state_folder(dir).unwrap();
    fs::create_dir_all(dir).unwrap();
    let pkcs8 = key.to_pkcs8v1().unwrap();
    koi_crypto::private::write_private(&dir.join(KEY_FILE), pkcs8.as_ref()).unwrap();
}

fn settings(pin: Option<Hash>) -> Settings {
    Settings {
        listen: "127.0.0.1:0".parse().unwrap(),
        hints: vec![],
        pin,
    }
}

/// A running machine. Dropping it stops it.
struct Running {
    node: Arc<Node>,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl Running {
    async fn stop(mut self) {
        self.node.stop();
        if let Some(t) = self.task.take() {
            t.await.unwrap().unwrap();
        }
    }
}

impl Drop for Running {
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

async fn run(dir: &Path, key: &PqdsaKeyPair, pin: Hash, now: &Arc<AtomicU64>) -> Running {
    plant_key(dir, key);
    run_open(dir, pin, now).await
}

async fn run_open(dir: &Path, pin: Hash, now: &Arc<AtomicU64>) -> Running {
    let node = Node::open(dir.to_owned(), settings(Some(pin)), clock_of(now))
        .await
        .unwrap();
    let task = Some(tokio::spawn(node.clone().run()));
    Running { node, task }
}

async fn until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "{what}: not within {limit:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    start.elapsed()
}

fn introduce(from: &Running, to: &Running) {
    from.node
        .links()
        .unwrap()
        .tell(to.node.key(), to.node.address(), false);
}

/// Roster 1 lists machines 0 (the keeper) to 2; roster 2 lists 0 and 1 and
/// removes 2.
fn rosters(mesh: &Mesh) -> (Vec<u8>, Vec<u8>) {
    let all = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    );
    let removes = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0, 1]),
        vec![id(&mesh.machines[2])],
        &mesh.operators[0],
    );
    (all, removes)
}

fn now0() -> Arc<AtomicU64> {
    Arc::new(AtomicU64::new(T0 + 10))
}

const JOURNAL_FILE: &str = "roster-journal-v1.json";

// ------------------------------------------------ the journal

/// The saved state at every limit at once is stored and read back.
#[tokio::test]
async fn the_state_at_every_limit_is_saved_and_read_back() {
    let frame = chain::MAX_PROOF_BYTES / chain::MAX_PROOF_FRAMES;
    let mut proof: Vec<String> = (0..chain::MAX_PROOF_FRAMES)
        .map(|_| STANDARD.encode(vec![0xa5; frame]))
        .collect();
    let rest = chain::MAX_PROOF_BYTES - frame * chain::MAX_PROOF_FRAMES;
    proof[0] = STANDARD.encode(vec![0xa5; frame + rest]);
    let hex = |i: usize| format!("{i:064x}");
    let saved = Saved {
        pin: Some(hex(0)),
        proof,
        checkpoint: Some(hex(1)),
        removed: (0..chain::MAX_REMEMBERED).map(hex).collect(),
        stamps: (0..2 * MAX_MEMBERS)
            .map(|_| STANDARD.encode(vec![0x5a; STAMP_FRAME]))
            .collect(),
        peers: (0..MAX_MEMBERS)
            .map(|i| {
                (
                    hex(i),
                    format!("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:{i:04x}]:65535"),
                )
            })
            .collect(),
        code_required: true,
        // A request at its largest: a frame with a signature and a tag.
        request: Some(STANDARD.encode(vec![0x5a; 16 * 1024])),
        join_hints: (0..crate::node::MAX_JOIN_HINTS)
            .map(|i| format!("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:{i:04x}]:65535"))
            .collect(),
        join_checkpoint: Some(hex(2)),
        grants: (0..crate::grants::MAX_GRANTS)
            .map(|i| crate::grants::Grant {
                at: hex(i),
                key: hex(i + 1),
                name: "n".repeat(crate::document::MAX_NAME),
                operations: crate::grants::OPERATIONS
                    .iter()
                    .map(|o| (*o).to_owned())
                    .collect(),
            })
            .collect(),
        kept: (0..crate::kept::MAX_KEPT)
            .map(|i| crate::kept::Entry {
                hash: hex(i),
                adopted_ms: u64::MAX,
            })
            .collect(),
    };
    let size = serde_json::to_vec(&saved).unwrap().len();
    assert!(size <= JOURNAL_BYTES, "{size} > {JOURNAL_BYTES}");
    let scratch = tempfile::tempdir().unwrap();
    let (journal, _) = Journal::open(scratch.path()).unwrap();
    journal.commit(&saved).await.unwrap();
    drop(journal);
    let (_, back) = Journal::open(scratch.path()).unwrap();
    assert!(back == saved);
}

/// Gate 2: a restart keeps the roster, the checkpoint and every remembered
/// removal after a clean stop, and after a crash at any point, and never
/// yields a lower roster.
///
/// A save replaces the journal by an atomic rename, and an adoption is
/// saved before anything acts on it, so the files a crash can leave are the
/// journal as some step committed it, with or without an unfinished staging
/// file beside it. Each step's file is kept as it was on disk the moment the
/// step returned, a torn staging file of the next step is put beside it, and
/// a machine is started on each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_the_roster_the_checkpoint_and_every_removal_after_a_stop_or_a_crash() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path().join("state");
    let (all, removes) = rosters(&mesh);
    // Three more rosters, each removing one more key nobody holds.
    let mut chain = vec![all.clone(), removes.clone()];
    for n in 3..=5u64 {
        let mut gone = vec![id(&mesh.machines[2])];
        gone.extend((3..=n).map(|i| [i as u8; 32]));
        let previous = chain.last().unwrap().clone();
        chain.push(mesh.successor(
            &mesh.genesis,
            &previous,
            n,
            mesh.members(&[0, 1]),
            gone,
            &mesh.operators[0],
        ));
    }
    plant_key(&dir, &mesh.machines[1]);
    let node = Node::open(dir.clone(), settings(Some(mesh.pin)), clock_of(&now))
        .await
        .unwrap();
    let journal = dir.join(JOURNAL_FILE);
    let mut committed = vec![fs::read(&journal).unwrap()];
    for r in &chain {
        node.offer(&[mesh.genesis.clone(), r.clone()], &[])
            .await
            .unwrap();
        // What the machine acts on is already on disk.
        let on_disk: Saved = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        let acting = node.links().unwrap().trust.view().roster;
        let saved_last = STANDARD.decode(on_disk.proof.last().unwrap()).unwrap();
        assert_eq!(hash_of(&saved_last), acting);
        committed.push(fs::read(&journal).unwrap());
    }
    let held = node.links().unwrap().trust.held();
    assert_eq!(held.removed.len(), 4);
    node.links().unwrap().stop();
    drop(node);

    // A clean stop: the machine comes back on exactly what it held.
    let back = Node::open(dir.clone(), settings(Some(mesh.pin)), clock_of(&now))
        .await
        .unwrap();
    let restored = back.links().unwrap().trust.held();
    assert_eq!(restored.current().hash, held.current().hash);
    assert_eq!(restored.checkpoint, held.checkpoint);
    assert_eq!(restored.removed, held.removed);
    assert_eq!(back.status().state, MachineState::Member);
    back.links().unwrap().stop();
    drop(back);

    // A crash after each step, with a torn write of the next one beside it.
    for (step, bytes) in committed.iter().enumerate() {
        let crashed = scratch.path().join(format!("crash-{step}"));
        plant_key(&crashed, &mesh.machines[1]);
        fs::write(crashed.join(JOURNAL_FILE), bytes).unwrap();
        if let Some(next) = committed.get(step + 1) {
            fs::write(
                crashed.join(".roster-journal-v1.json.stage-torn"),
                &next[..next.len() / 2],
            )
            .unwrap();
        }
        let node = Node::open(crashed.clone(), settings(Some(mesh.pin)), clock_of(&now))
            .await
            .unwrap();
        let number = node.status().number.unwrap_or(0);
        assert_eq!(number, step as u64, "a crash after step {step}");
        if let Some(links) = node.links() {
            let h = links.trust.held();
            assert_eq!(h.checkpoint, mesh.pin);
            // Every removal that step had made is still remembered.
            assert_eq!(h.removed.len(), step - 1, "a crash after step {step}");
            links.stop();
        }
    }
}

/// Gate 2 and the named limits: a member holding the largest proof, the
/// most remembered removals and the most stamps the limits allow saves its
/// state and restarts on it. Every document is real and signed by test keys
/// from fixed seeds: 255 frames filling the proof's byte limit, 16,384
/// remembered removals, and a current roster listing 1,024 keepers with two
/// stamps each (one for now, one from the future, the most `Trust` keeps for
/// a keeper). A boundary test, run with `--ignored` at wrap-ups.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a boundary test: run with --ignored at wrap-ups"]
async fn a_member_at_every_limit_saves_its_state_and_restarts_on_it() {
    use testkit::{authority, epoch_start, member};
    let started = std::time::Instant::now();
    let mesh = Mesh::new();
    let gone = |from: u32, n: u32| -> Vec<KeyId> {
        (from..from + n)
            .map(|i| {
                let mut k = [0xeeu8; 32];
                k[..4].copy_from_slice(&i.to_be_bytes());
                k
            })
            .collect()
    };
    let keepers: Vec<PqdsaKeyPair> = (0..MAX_MEMBERS as u32)
        .map(|i| {
            let mut seed = [0x4bu8; 32];
            seed[..4].copy_from_slice(&i.to_be_bytes());
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap()
        })
        .collect();
    let members: Vec<_> = keepers
        .iter()
        .enumerate()
        .map(|(i, k)| member(id(k), &format!("k{i:04}"), Duties::KEEPER))
        .collect();
    let auth = || authority(&mesh.recovery, &[&mesh.operators[0], &mesh.operators[1]]);
    let starts = chain::MAX_PROOF_FRAMES - 2;
    let probe = epoch_start(
        mesh.pin,
        &mesh.genesis,
        &mesh.genesis,
        1,
        auth(),
        members.clone(),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let current_removed =
        (((document::MAX_FRAME - probe.len() - 1024) / 32).min(document::MAX_REMOVED)) as u32;
    let empty_start = epoch_start(
        mesh.pin,
        &mesh.genesis,
        &mesh.genesis,
        1,
        auth(),
        vec![],
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let budget =
        chain::MAX_PROOF_BYTES - mesh.genesis.len() - (probe.len() + 32 * current_removed as usize);
    let per_start =
        (((budget / starts - empty_start.len() - 64) / 32).min(document::MAX_REMOVED)) as u32;
    let mut frames = vec![mesh.genesis.clone()];
    for n in 1..=starts as u64 {
        let anchor = frames.last().unwrap().clone();
        frames.push(epoch_start(
            mesh.pin,
            &anchor,
            &anchor,
            n,
            auth(),
            vec![],
            gone(n as u32 * 100_000, per_start),
            vec![],
            &mesh.recovery,
            None,
        ));
    }
    let last_start = frames.last().unwrap().clone();
    let mut remembered = per_start;
    let mut number = starts as u64;
    let mut successors = Vec::new();
    let mut previous = last_start.clone();
    while remembered < chain::MAX_REMEMBERED as u32 {
        number += 1;
        let n = current_removed.min(chain::MAX_REMEMBERED as u32 - remembered);
        let frame = mesh.successor(
            &last_start,
            &previous,
            number,
            members.clone(),
            gone(1_000_000_000 + remembered, n),
            &mesh.operators[0],
        );
        remembered += n;
        previous = frame.clone();
        successors.push(frame);
    }
    let held_frame = successors.last().unwrap().clone();
    let held_roster =
        document::Roster::parse(document::Envelope::split(&held_frame).unwrap().body).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path().join("state");
    let wall = wall_clock();
    let node = Node::open(dir.clone(), settings(Some(mesh.pin)), wall.clone())
        .await
        .unwrap();
    for s in &successors {
        let mut offer = frames.clone();
        offer.push(s.clone());
        node.offer(&offer, &[]).await.unwrap();
    }
    let now = wall();
    let stamps: Vec<Vec<u8>> = keepers
        .iter()
        .flat_map(|k| {
            [now, now + 24 * 60 * 60 * 1000]
                .map(|at| stamp(mesh.pin, &held_frame, &held_roster, at, k))
        })
        .collect();
    let mut proof = frames.clone();
    proof.push(held_frame.clone());
    node.offer(&proof, &stamps).await.unwrap();
    node.persist().await.unwrap();
    let before = node.saved.lock().unwrap().clone();
    let proof_bytes: usize = proof.iter().map(Vec::len).sum();
    let journal_bytes = serde_json::to_vec(&before).unwrap().len();
    assert_eq!(before.proof.len(), chain::MAX_PROOF_FRAMES);
    assert!(proof_bytes <= chain::MAX_PROOF_BYTES);
    assert!(
        chain::MAX_PROOF_BYTES - proof_bytes < 256 * 1024,
        "{proof_bytes}"
    );
    assert_eq!(before.removed.len(), chain::MAX_REMEMBERED);
    assert_eq!(before.stamps.len(), 2 * MAX_MEMBERS);
    node.links().unwrap().stop();
    drop(node);

    let back = Node::open(dir.clone(), settings(Some(mesh.pin)), wall)
        .await
        .unwrap();
    let after = back.saved.lock().unwrap().clone();
    assert!(after == before, "the restarted state differs");
    let links = back.links().unwrap();
    let held = links.trust.held();
    assert_eq!(held.current().hash, hash_of(&held_frame));
    assert_eq!(held.removed.len(), chain::MAX_REMEMBERED);
    assert_eq!(links.trust.stamps().len(), 2 * MAX_MEMBERS);
    links.stop();
    println!(
        "largest state: {} frames, {proof_bytes} proof bytes of {}, {} removals, {} stamps, \
         journal {journal_bytes} bytes of {JOURNAL_BYTES}, in {:.1} s",
        before.proof.len(),
        chain::MAX_PROOF_BYTES,
        before.removed.len(),
        before.stamps.len(),
        started.elapsed().as_secs_f64()
    );
}

// ------------------------------------------------ status and applications

/// Gate 2 in one process: an application that asks which peers are
/// verified gets the Joined links, and follows a removal without asking
/// again. P7: the removed machine reports itself Cut off and says how many
/// members refuse it, and it is shown nothing. A member that reaches nobody
/// says so and stays a member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applications_follow_the_verified_peers_and_a_removed_machine_is_cut_off() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let (all, removes) = rosters(&mesh);
    let mut machines = Vec::new();
    for i in 0..3 {
        let m = run(
            &scratch.path().join(format!("m{i}")),
            &mesh.machines[i],
            mesh.pin,
            &now,
        )
        .await;
        m.node
            .offer(&[mesh.genesis.clone(), all.clone()], &[])
            .await
            .unwrap();
        machines.push(m);
    }
    let [a, b, c] = &machines[..] else {
        unreachable!()
    };
    // Alone at first: a member that reaches nobody.
    let s = b.node.status();
    assert_eq!(s.state, MachineState::Member);
    assert!(s.state_reason.contains("alone"), "{}", s.state_reason);
    assert!(a.node.status().keeper);
    introduce(b, a);
    introduce(c, a);
    introduce(c, b);
    let mut follow = a.node.follow();
    until("all joined", Duration::from_secs(5), || {
        machines.iter().all(|m| m.node.verified().len() == 2)
    })
    .await;
    until("the list followed", Duration::from_secs(2), || {
        follow.borrow_and_update().len() == 2
    })
    .await;
    assert!(follow.borrow().iter().any(|p| p.key == c.node.key()));
    // The removal: A's application sees it without asking again.
    let start = Instant::now();
    a.node
        .offer(&[mesh.genesis.clone(), removes.clone()], &[])
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if !follow
                .borrow_and_update()
                .iter()
                .any(|p| p.key == c.node.key())
            {
                break;
            }
            follow.changed().await.unwrap();
        }
    })
    .await
    .expect("the list followed the removal within a second");
    println!(
        "an application saw the removal {} us after the roster was offered",
        start.elapsed().as_micros()
    );
    // B learns it over its link, and C is refused by both.
    until("C cut off", Duration::from_secs(15), || {
        let s = c.node.status();
        s.state == MachineState::CutOff && s.state_reason.contains("all 2 refuse")
    })
    .await;
    let s = c.node.status();
    assert_eq!(
        s.state_reason,
        "Reached 2 members, and all 2 refuse this machine"
    );
    assert!(c.node.verified().is_empty());
    // C was shown nothing: it holds the roster it had.
    assert_eq!(s.number, Some(1));
    drop(machines);
}

/// P10: someone on the local network repeats a member's mDNS advertisement
/// from another address. The link that takes it makes at most one call
/// there in the time it waits, the call counts as no answer, and the Joined
/// link is not disturbed. A name that is no listed key's tag is ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p10_a_repeated_advertisement_from_another_address_disturbs_no_joined_link() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let (all, _) = rosters(&mesh);
    let mut machines = Vec::new();
    for i in 0..2 {
        let m = run(
            &scratch.path().join(format!("m{i}")),
            &mesh.machines[i],
            mesh.pin,
            &now,
        )
        .await;
        m.node
            .offer(&[mesh.genesis.clone(), all.clone()], &[])
            .await
            .unwrap();
        machines.push(m);
    }
    let [a, b] = &machines[..] else {
        unreachable!()
    };
    // B is found the way the daemon finds it: by its advertisement.
    let advertised = b.node.advertisement().expect("B is listed");
    assert_eq!(a.node.heard(&[(advertised.clone(), b.node.address())]), 1);
    until("joined", Duration::from_secs(5), || {
        a.node.verified().iter().any(|p| p.key == b.node.key())
    })
    .await;
    let joined_for = |m: &Running, k: KeyId| m.node.links().unwrap().links()[&k].joined_for;
    let before = joined_for(a, b.node.key()).unwrap();

    // The repeat: B's tag from an address where nothing answers.
    let hollow = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let elsewhere = hollow.local_addr().unwrap();
    drop(hollow);
    assert_eq!(a.node.heard(&[(advertised.clone(), elsewhere)]), 1);
    assert_eq!(
        a.node
            .heard(&[("0123456789abcdef0123456789abcdef".into(), elsewhere)]),
        0
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let view = &a.node.links().unwrap().links()[&b.node.key()];
    assert_eq!(view.state, link::State::Joined);
    assert_eq!(
        view.address,
        Some(b.node.address()),
        "the proven address stays"
    );
    assert!(view.joined_for.unwrap() > before, "the same connection");
    assert!(b.node.verified().iter().any(|p| p.key == a.node.key()));
    drop(machines);
}

// ------------------------------------------------ the lifecycle

/// Found by CI at the wrap-up (macOS, and Windows before): a stopped
/// machine kept its folder's lock while any task still held it, so a
/// machine opened again on the folder in the same process, as leaving and
/// joining again does, could find it in use. Once `run` returns the folder
/// is free, and the stopped machine writes nothing more.
#[tokio::test]
async fn a_stopped_machine_frees_its_folder_while_a_task_still_holds_it() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path().join("m0");
    let first = run(&dir, &mesh.machines[0], mesh.pin, &now).await;
    let held = first.node.clone();
    first.stop().await;
    let again = run_open(&dir, mesh.pin, &now).await;
    let e = held.require_code().await.unwrap_err().to_string();
    assert!(e.contains("stopped"), "{e}");
    again.stop().await;
}

/// The lifecycle: first answer, a live change, withdrawal (a removal, and a
/// peer that goes away) and recovery (the peer comes back on its saved
/// state and joins with no step by anyone). Work and memory stay bounded:
/// the table holds one link per listed key, nothing waits at the door, no
/// ask is left open, and the number of live tasks does not grow from one
/// round of going and coming back to the next. When every machine stops,
/// the tasks return to the baseline counted before the first started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lifecycle_stays_bounded_and_returns_to_its_baseline() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let (all, removes) = rosters(&mesh);
    let start = |i: usize| {
        let dir = scratch.path().join(format!("m{i}"));
        let (mesh, now, all) = (&mesh, &now, all.clone());
        async move {
            let m = if dir.exists() {
                run_open(&dir, mesh.pin, now).await
            } else {
                run(&dir, &mesh.machines[i], mesh.pin, now).await
            };
            if m.node.links().is_none() {
                m.node
                    .offer(&[mesh.genesis.clone(), all], &[])
                    .await
                    .unwrap();
            }
            m
        }
    };
    let a = start(0).await;
    let c = start(2).await;
    let b = start(1).await;
    introduce(&b, &a);
    introduce(&c, &a);
    // First answer.
    let first = until("first answer", Duration::from_secs(5), || {
        a.node.verified().len() == 2
    })
    .await;
    let bounded = |m: &Running| {
        let links = m.node.links().unwrap();
        let listed = links.trust.view().listed.len() - 1;
        let (held, guesses, asking, door) = links.census();
        assert_eq!(held, listed, "one link per other listed key");
        assert_eq!(guesses, 0);
        asking == 0 && door == (0, 0)
    };
    until("A idle", Duration::from_secs(3), || bounded(&a)).await;
    // A live change: a removal crosses the link.
    a.node
        .offer(&[mesh.genesis.clone(), removes.clone()], &[])
        .await
        .unwrap();
    until("B follows", Duration::from_secs(2), || {
        b.node.status().number == Some(2) && !b.node.verified().iter().any(|p| p.name == "m2")
    })
    .await;
    drop(c);
    until("A idle after the removal", Duration::from_secs(3), || {
        bounded(&a)
    })
    .await;
    // Withdrawal and recovery, three times.
    let mut b = b;
    let mut tasks = Vec::new();
    for round in 0..3 {
        b.stop().await;
        until("A sees B gone", Duration::from_secs(60), || {
            a.node.verified().is_empty()
        })
        .await;
        b = start(1).await;
        assert_eq!(b.node.status().number, Some(2), "B restarted on its state");
        let took = until("B back", Duration::from_secs(70), || {
            a.node.verified().len() == 1 && b.node.verified().len() == 1
        })
        .await;
        until("A idle", Duration::from_secs(3), || bounded(&a)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        tasks.push(metrics.num_alive_tasks());
        println!("round {round}: B rejoined in {} ms", took.as_millis());
    }
    assert!(
        tasks.windows(2).all(|w| w[1] <= w[0] + 2),
        "live tasks grew across rounds: {tasks:?}"
    );
    println!(
        "lifecycle: first answer {} ms, live tasks per round {tasks:?}, baseline {baseline}",
        first.as_millis()
    );
    drop(b);
    drop(a);
    let back = until("tasks return to baseline", Duration::from_secs(15), || {
        metrics.num_alive_tasks() <= baseline
    })
    .await;
    println!(
        "tasks back to baseline {} ms after the machines stopped",
        back.as_millis()
    );
}

// ------------------------------------------------ joining (Phase 4)

const WINDOW_DEADLINE: u64 = T0 + 3_600_000;

/// The roster after `previous` in `pin`'s mesh (first roster `genesis`),
/// listing `members`, with a join window open until `WINDOW_DEADLINE`.
fn with_window(
    pin: Hash,
    genesis: &[u8],
    previous: &[u8],
    number: u64,
    members: Vec<doc::Member>,
    signer: &PqdsaKeyPair,
) -> Vec<u8> {
    let anchor = doc::Roster::parse(doc::Envelope::split(genesis).unwrap().body).unwrap();
    let mut r = roster(
        linked_head(
            anchor.head.epoch,
            number,
            T0 + number,
            pin,
            hash_of(previous),
            hash_of(genesis),
        ),
        anchor.authority.clone(),
        members,
        vec![],
    );
    r.join = Some(doc::JoinWindow {
        deadline_ms: WINDOW_DEADLINE,
        cap: 64,
        name_address: false,
    });
    sign(&r, signer)
}

/// A newcomer that asks with `string` as `name`, running.
async fn newcomer(
    dir: &Path,
    key: Option<&PqdsaKeyPair>,
    string: &JoinString,
    name: &str,
    now: &Arc<AtomicU64>,
) -> Running {
    if let Some(key) = key {
        plant_key(dir, key);
    }
    let node = Node::open(dir.to_owned(), settings(None), clock_of(now))
        .await
        .unwrap();
    node.join(string, name).await.unwrap();
    let task = Some(tokio::spawn(node.clone().run()));
    Running { node, task }
}

fn listed_by(n: &Running) -> bool {
    n.node
        .links()
        .is_some_and(|l| l.trust.view().listed.contains(&n.node.key()))
}

/// J3 (Gate 4): a newcomer whose only address leads to an impostor keeper
/// of another mesh stays Asking and adopts nothing, though the impostor
/// lists its key and shows it a roster. A newcomer given the impostor's own
/// pin adopts that roster from the same keeper: the impostor did show it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn j3_a_newcomer_that_reaches_an_impostor_keeper_stays_asking() {
    let real = Mesh::new();
    let now = now0();
    // Another mesh: the same keys, another first roster, another pin.
    let mut g = real.genesis_roster.clone();
    g.head = genesis_head(T0 + 5);
    let other_genesis = sign(&g, &real.recovery);
    let other_pin = hash_of(&other_genesis);
    assert_ne!(other_pin, real.pin);
    let victim = seeded(0x51);
    let control = seeded(0x52);
    let mut members = real.members(&[0]);
    members.push(member(id(&victim), "victim", 0));
    members.push(member(id(&control), "control", 0));
    let listing = with_window(
        other_pin,
        &other_genesis,
        &other_genesis,
        1,
        members,
        &real.operators[0],
    );
    let scratch = tempfile::tempdir().unwrap();
    let impostor = run(
        &scratch.path().join("i"),
        &real.machines[0],
        other_pin,
        &now,
    )
    .await;
    impostor
        .node
        .offer(&[other_genesis.clone(), listing], &[])
        .await
        .unwrap();
    let hint = |pin| JoinString {
        pin,
        checkpoint: None,
        invite: None,
        hints: vec![impostor.node.address()],
    };
    let asking = newcomer(
        &scratch.path().join("v"),
        Some(&victim),
        &hint(real.pin),
        "victim",
        &now,
    )
    .await;
    let followed = newcomer(
        &scratch.path().join("c"),
        Some(&control),
        &hint(other_pin),
        "control",
        &now,
    )
    .await;
    until(
        "the control adopts the impostor's roster",
        Duration::from_secs(20),
        || listed_by(&followed),
    )
    .await;
    // The victim has called at least as often as the control did.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(asking.node.links().is_none(), "the victim adopted a roster");
    let s = asking.node.status();
    assert_eq!(s.pin, Some(real.pin));
    assert_eq!(s.state, MachineState::Asking);
    assert!(s.joining.is_some(), "the victim still asks");
}

/// Gate 4, scale: 25 machines admitted by one approval with invites, then
/// 25 more by one approval with pasted fingerprints. In-process machines
/// on loopback, each with its own key, journal and peer port; the keeper's
/// review and the one roster it signs, as the operator computer's approval
/// builds them. Runs at the gate (about a minute).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "Gate 4 scale reading: runs once at the gate"]
async fn scale_25_machines_join_in_one_batch_with_invites_and_with_fingerprints() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let opened = with_window(
        mesh.pin,
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0]),
        &mesh.operators[0],
    );
    let keeper = run(&scratch.path().join("k"), &mesh.machines[0], mesh.pin, &now).await;
    keeper
        .node
        .offer(&[mesh.genesis.clone(), opened.clone()], &[])
        .await
        .unwrap();
    let mut previous = opened;
    let mut members = mesh.members(&[0]);
    let mut everyone = Vec::new();
    for (batch, with_invites) in [(0u8, true), (1, false)] {
        let started = Instant::now();
        let mut issued = Vec::new();
        let mut machines = Vec::new();
        for i in 0..25u8 {
            let name = format!("b{batch}m{i:02}");
            let secret = [0x40 + batch * 32 + i; crate::request::INVITE_SECRET];
            if with_invites {
                issued.push(crate::join::Issued {
                    invite: Arc::new(crate::request::Invite::from_secret(&secret)),
                    name: name.clone(),
                    used: false,
                    window_deadline_ms: Some(WINDOW_DEADLINE),
                });
            }
            let string = JoinString {
                pin: mesh.pin,
                checkpoint: None,
                invite: with_invites.then_some(secret),
                hints: vec![keeper.node.address()],
            };
            let dir = scratch.path().join(&name);
            machines.push(newcomer(&dir, None, &string, &name, &now).await);
        }
        let links = keeper.node.links().unwrap();
        // As an approval does: the admitted leave the waiting list.
        links.desk().drop_listed(&links.trust.view().listed);
        until("every request held", Duration::from_secs(60), || {
            links.desk().list(Some(WINDOW_DEADLINE)).len() == 25
        })
        .await;
        let asked = started.elapsed();
        let waiting = links.desk().list(Some(WINDOW_DEADLINE));
        let given = crate::join::Given {
            fingerprints: if with_invites {
                Default::default()
            } else {
                machines
                    .iter()
                    .map(|m| m.node.joining_info().unwrap().fingerprint)
                    .collect()
            },
            now_ms: now.load(Ordering::SeqCst),
            ..Default::default()
        };
        let held = links.trust.held();
        let entries =
            crate::join::review(&waiting, &issued, &given, held.current().roster.join, &held);
        let want = if with_invites {
            doc::Evidence::Invite
        } else {
            doc::Evidence::Fingerprint
        };
        for e in &entries {
            assert_eq!(e.verdict, Ok(want), "{}", e.name);
            members.push(doc::Member {
                key: e.key,
                name: e.name.clone(),
                duties: doc::Duties(0),
                evidence: want,
                role: doc::Role::Member,
                web: None,
                renewal: None,
                guest: None,
            });
        }
        let number = 2 + u64::from(batch);
        let next = with_window(
            mesh.pin,
            &mesh.genesis,
            &previous,
            number,
            members.clone(),
            &mesh.operators[0],
        );
        let approved = Instant::now();
        keeper
            .node
            .offer(&[mesh.genesis.clone(), next.clone()], &[])
            .await
            .unwrap();
        previous = next;
        until(
            "every newcomer listed and joined",
            Duration::from_secs(60),
            || machines.iter().all(listed_by) && keeper.node.verified().len() == members.len() - 1,
        )
        .await;
        println!(
            "Gate 4 scale, {}: 25 requests held {:?} after the first join; all 25 members and \
             Joined to the keeper {:?} after the one approval; {:?} in all. Steps: one join \
             string per machine, one review, one signed roster.",
            if with_invites {
                "invites"
            } else {
                "fingerprints"
            },
            asked,
            approved.elapsed(),
            started.elapsed()
        );
        everyone.extend(machines);
    }
    drop(everyone);
}

// ------------------------------------------------ removal and duties (Phase 5)

const WINDOW_MS: u64 = chain::DEFAULT_STAMP_WINDOW_S as u64 * 1000;

/// The operator-signed roster `number` after `previous`, signed at `at_ms`,
/// listing machines `members` as (index, keeper) and removing `removed`.
fn next_roster(
    mesh: &Mesh,
    previous: &[u8],
    number: u64,
    at_ms: u64,
    members: &[(usize, bool)],
    removed: &[usize],
) -> Vec<u8> {
    let r = roster(
        linked_head(
            0,
            number,
            at_ms,
            mesh.pin,
            hash_of(previous),
            hash_of(&mesh.genesis),
        ),
        mesh.genesis_roster.authority.clone(),
        members
            .iter()
            .map(|(i, keeper)| {
                member(
                    id(&mesh.machines[*i]),
                    &format!("m{i}"),
                    if *keeper { doc::Duties::KEEPER } else { 0 },
                )
            })
            .collect(),
        removed.iter().map(|i| id(&mesh.machines[*i])).collect(),
    );
    sign(&r, &mesh.operators[0])
}

/// Machines 0 to `n - 1` running on `roster`, each joined to every other.
async fn joined(
    mesh: &Mesh,
    scratch: &Path,
    roster: &[u8],
    n: usize,
    now: &Arc<AtomicU64>,
) -> Vec<Running> {
    let mut machines = Vec::new();
    for i in 0..n {
        let m = run(
            &scratch.join(format!("m{i}")),
            &mesh.machines[i],
            mesh.pin,
            now,
        )
        .await;
        m.node
            .offer(&[mesh.genesis.clone(), roster.to_vec()], &[])
            .await
            .unwrap();
        machines.push(m);
    }
    for i in 0..n {
        for j in 0..i {
            introduce(&machines[i], &machines[j]);
        }
    }
    until("every link joined", Duration::from_secs(10), || {
        machines.iter().all(|m| m.node.verified().len() == n - 1)
    })
    .await;
    machines
}

fn kinds(m: &Running) -> Vec<String> {
    m.node.attention().into_iter().map(|a| a.kind).collect()
}

fn holds_number(m: &Running, n: u64) -> bool {
    m.node.status().number == Some(n)
}

/// Gate 5, the removed key (R8): once a member has seen a key removed, it
/// never honors that key again, even when a roster an operator key signed
/// lists it. It adopts that roster, refuses the entry and says so in its
/// attention list, which clears once a roster stops listing the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate5_no_member_honors_a_removed_key_again_even_when_an_operator_roster_lists_it() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let (all, removes) = rosters(&mesh);
    let machines = joined(&mesh, scratch.path(), &all, 3, &now).await;
    let [a, b, c] = &machines[..] else {
        unreachable!()
    };
    a.node
        .offer(&[mesh.genesis.clone(), removes.clone()], &[])
        .await
        .unwrap();
    until("B holds the removal", Duration::from_secs(2), || {
        holds_number(b, 2)
    })
    .await;
    // An operator key lists C again, and does not restore it.
    let again = next_roster(
        &mesh,
        &removes,
        3,
        T0 + 3,
        &[(0, true), (1, false), (2, false)],
        &[],
    );
    let outcome = a
        .node
        .offer(&[mesh.genesis.clone(), again.clone()], &[])
        .await
        .unwrap();
    assert_eq!(
        outcome,
        Outcome::Adopted {
            removed: vec![],
            forgotten: vec![],
            refused: vec![c.node.key()]
        }
    );
    until("B adopts it", Duration::from_secs(2), || holds_number(b, 3)).await;
    introduce(c, a);
    introduce(c, b);
    tokio::time::sleep(Duration::from_secs(3)).await;
    for m in [a, b] {
        assert!(!m.node.verified().iter().any(|p| p.key == c.node.key()));
        assert!(
            kinds(m).contains(&"removed-listed".to_string()),
            "{:?}",
            kinds(m)
        );
    }
    assert!(c.node.verified().is_empty());
    assert_eq!(c.node.status().state, MachineState::CutOff);
    // A roster that stops listing it: the item clears.
    let drops = next_roster(&mesh, &again, 4, T0 + 4, &[(0, true), (1, false)], &[]);
    a.node
        .offer(&[mesh.genesis.clone(), drops], &[])
        .await
        .unwrap();
    until("the item clears", Duration::from_secs(2), || {
        [a, b]
            .iter()
            .all(|m| holds_number(m, 4) && !kinds(m).contains(&"removed-listed".to_string()))
    })
    .await;
}

/// Gate 5, grants (R13): a member acts on another only through a grant the
/// destination recorded against its key, set up on the destination alone.
/// A member with no grant, an operation no machine grants and a grant
/// record copied to another machine are refused. Taking the grant back, or
/// removing the member, ends the access within a second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate5_r13_a_member_acts_on_another_only_through_a_grant_recorded_against_its_key() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let (all, removes) = rosters(&mesh);
    let machines = joined(&mesh, scratch.path(), &all, 3, &now).await;
    let [a, b, c] = &machines[..] else {
        unreachable!()
    };
    let refused = |r: Result<serde_json::Value>| r.unwrap_err().to_string();
    // No grant: refused.
    assert!(
        refused(c.node.ask("m1", "status").await).contains("grants that key no status"),
        "no grant"
    );
    // B records one for C, and C asks over its own link.
    let grant = b.node.grant("m2", &["status".into()]).await.unwrap();
    assert_eq!(grant.key, doc::hex(&c.node.key()));
    assert_eq!(grant.at, doc::hex(&b.node.key()));
    let answer = c.node.ask("m1", "status").await.unwrap();
    assert_eq!(answer["name"], "m1");
    assert_eq!(answer["state"], "member");
    // A holds no grant on B; no machine grants anything but its list.
    assert!(refused(a.node.ask("m1", "status").await).contains("grants that key no status"));
    assert!(b.node.grant("m0", &["shell".into()]).await.is_err());
    assert!(refused(c.node.ask("m1", "shell").await).contains("no such operation"));
    // B's record copied to A's state grants nothing on A.
    a.node.saved.lock().unwrap().grants.push(grant.clone());
    assert!(a.node.grants().is_empty());
    assert!(refused(c.node.ask("m0", "status").await).contains("grants that key no status"));
    // The grant taken back: the next call is refused.
    b.node.ungrant("m2", &[]).await.unwrap();
    let start = Instant::now();
    assert!(c.node.ask("m1", "status").await.is_err());
    let after_ungrant = start.elapsed();
    assert!(after_ungrant < Duration::from_secs(1), "{after_ungrant:?}");
    // The member removed: its calls end within a second of the removal.
    b.node.grant("m2", &["status".into()]).await.unwrap();
    c.node.ask("m1", "status").await.unwrap();
    let start = Instant::now();
    a.node
        .offer(&[mesh.genesis.clone(), removes], &[])
        .await
        .unwrap();
    let mut ended = None;
    while start.elapsed() < Duration::from_secs(2) {
        if c.node.ask("m1", "status").await.is_err() {
            ended = Some(start.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ended = ended.expect("C's calls ended");
    assert!(ended < Duration::from_secs(1), "{ended:?}");
    println!(
        "R13: the grant taken back ended C's access at its next call ({} us); the removal ended \
         it {} ms after A adopted it",
        after_ungrant.as_micros(),
        ended.as_millis()
    );
}

/// Every running machine takes a turn at the clock `now`: a keeper stamps
/// when one is due, and every machine judges its freshness again.
async fn turns(machines: &[&Running]) {
    for m in machines {
        m.node.turn().await;
    }
}

/// Gate 5, two keepers: with one of two keepers stopped, nothing changes.
/// The other keeps stamping, and for one and a half windows the remaining
/// members stay fresh and joined. The attention list names the quiet keeper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate5_with_two_keepers_stopping_one_changes_nothing() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let two = next_roster(
        &mesh,
        &mesh.genesis,
        1,
        T0 + 1,
        &[(0, true), (1, true), (2, false)],
        &[],
    );
    let mut machines = joined(&mesh, scratch.path(), &two, 3, &now).await;
    let stopped = machines.remove(1);
    let b_key = stopped.node.key();
    stopped.stop().await;
    let (a, c) = (&machines[0], &machines[1]);
    for step in 1..=3u64 {
        let at = T0 + 10 + step * WINDOW_MS / 2;
        now.store(at, Ordering::SeqCst);
        turns(&[a, c]).await;
        until("C holds A's new stamp", Duration::from_secs(5), || {
            matches!(
                c.node.status().freshness,
                Some(Freshness::Fresh { until_ms }) if until_ms >= at + WINDOW_MS
            )
        })
        .await;
        for m in [a, c] {
            let s = m.node.status();
            assert_eq!(s.state, MachineState::Member, "{}", s.state_reason);
        }
        assert!(c.node.verified().iter().any(|p| p.key == a.node.key()));
        assert!(a.node.verified().iter().any(|p| p.key == c.node.key()));
    }
    assert!(!c.node.verified().iter().any(|p| p.key == b_key));
    assert!(
        kinds(c).contains(&"quiet-keeper".to_string()),
        "{:?}",
        kinds(c)
    );
    assert!(!kinds(c).contains(&"stale".to_string()));
}

/// Gate 5, the only keeper stopped (L4, then L3): when the window ends,
/// peers stop accepting each other, and every member's status and attention
/// list give the reason. One approved roster naming another keeper
/// restores the mesh, with no step on the members.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate5_l4_l3_with_the_only_keeper_stopped_peers_stop_at_the_window_end_and_one_approval_restores_them()
 {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let (all, _) = rosters(&mesh);
    let mut machines = joined(&mesh, scratch.path(), &all, 3, &now).await;
    let keeper = machines.remove(0);
    keeper.stop().await;
    let (b, c) = (&machines[0], &machines[1]);
    // L4: nobody acts, and the window ends.
    let late = T0 + 10 + WINDOW_MS + 60_000;
    now.store(late, Ordering::SeqCst);
    turns(&[b, c]).await;
    until(
        "peers stop accepting each other",
        Duration::from_secs(5),
        || b.node.verified().is_empty() && c.node.verified().is_empty(),
    )
    .await;
    for m in [b, c] {
        let s = m.node.status();
        assert_eq!(s.state, MachineState::CutOff);
        assert!(s.state_reason.contains("Stale"), "{}", s.state_reason);
        let k = kinds(m);
        assert!(k.contains(&"stale".to_string()), "{k:?}");
        assert!(k.contains(&"quiet-keeper".to_string()), "{k:?}");
    }
    // L3: one approval gives the duty to B, delivered to B (as the
    // operator's computer would deliver it to a member it reaches).
    let moved = next_roster(
        &mesh,
        &all,
        2,
        late,
        &[(0, false), (1, true), (2, false)],
        &[],
    );
    let start = Instant::now();
    b.node
        .offer(&[mesh.genesis.clone(), moved], &[])
        .await
        .unwrap();
    turns(&[b]).await;
    until("the mesh is restored", Duration::from_secs(60), || {
        holds_number(c, 2)
            && b.node.verified().iter().any(|p| p.key == c.node.key())
            && c.node.verified().iter().any(|p| p.key == b.node.key())
    })
    .await;
    for m in [b, c] {
        let s = m.node.status();
        assert_eq!(s.state, MachineState::Member, "{}", s.state_reason);
        assert!(!kinds(m).contains(&"stale".to_string()));
    }
    println!(
        "L3: one approval naming B as keeper restored B and C {} ms after B adopted it",
        start.elapsed().as_millis()
    );
}

/// Gate 5, the attention list on a whole machine: empty on a healthy mesh
/// (two keepers, every link joined, fresh), and each condition appears when
/// caused and clears when fixed: one keeper, a quiet keeper. The removed key
/// is the R8 test above, the stale roster the L4 test, and the link
/// conditions (P5, P8, P9) are in `links::tests`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate5_the_attention_list_is_empty_when_healthy_and_follows_each_cause() {
    let mesh = Mesh::new();
    let now = now0();
    let scratch = tempfile::tempdir().unwrap();
    let two = next_roster(
        &mesh,
        &mesh.genesis,
        1,
        T0 + 1,
        &[(0, true), (1, true), (2, false)],
        &[],
    );
    let mut machines = joined(&mesh, scratch.path(), &two, 3, &now).await;
    for m in &machines {
        assert_eq!(m.node.attention(), vec![], "a healthy mesh");
    }
    // One keeper: caused by a roster that releases B, fixed by one that
    // gives the duty back.
    let one = next_roster(
        &mesh,
        &two,
        2,
        T0 + 2,
        &[(0, true), (1, false), (2, false)],
        &[],
    );
    machines[0]
        .node
        .offer(&[mesh.genesis.clone(), one.clone()], &[])
        .await
        .unwrap();
    until("one keeper shows", Duration::from_secs(3), || {
        machines.iter().all(|m| kinds(m) == ["keepers"])
    })
    .await;
    let back = next_roster(
        &mesh,
        &one,
        3,
        T0 + 3,
        &[(0, true), (1, true), (2, false)],
        &[],
    );
    machines[0]
        .node
        .offer(&[mesh.genesis.clone(), back], &[])
        .await
        .unwrap();
    until("it clears", Duration::from_secs(3), || {
        machines.iter().all(|m| m.node.attention().is_empty())
    })
    .await;
    // A quiet keeper: B stops and its newest stamp grows old; it clears
    // when B runs again.
    let dir_b = scratch.path().join("m1");
    machines.remove(1).stop().await;
    now.store(T0 + 10 + WINDOW_MS / 2 + 60_000, Ordering::SeqCst);
    turns(&[&machines[0], &machines[1]]).await;
    let shown = tokio::time::timeout(Duration::from_secs(3), async {
        while !machines.iter().all(|m| kinds(m) == ["quiet-keeper"]) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        shown.is_ok(),
        "{:?}",
        machines
            .iter()
            .map(|m| m.node.attention())
            .collect::<Vec<_>>()
    );
    let b = run_open(&dir_b, mesh.pin, &now).await;
    introduce(&b, &machines[0]);
    introduce(&b, &machines[1]);
    until("it clears", Duration::from_secs(10), || {
        machines.iter().all(|m| m.node.attention().is_empty()) && b.node.attention().is_empty()
    })
    .await;
}
