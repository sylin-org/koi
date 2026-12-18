//! The five Phase 1 properties (plan, Phase 1) against a plain model of
//! format sections 3.5 and 3.8 (review 11.3).
//!
//! The model shares parsing and signature checks with the library. It does
//! not call `Held`, `Proof`, the rank or anything else in `chain` that
//! decides validity of an epoch start, order, checkpoint or memory: it
//! re-derives each of them with plain lists and loops over parsed rosters.
//! The library is the system under test, driven the way the node drives
//! it: judge, save, adopt, and sometimes restart from what was saved.
//!
//! Generator: SplitMix64 from `PROPERTY_SEED`, `MODEL_CASES` histories.
//! Both are recorded in the evidence ledger.
use super::tests::Rng;
use super::{Held, MAX_NUMBER_STEP, MAX_REMEMBERED, Outcome, Rank, verify_signature};
use crate::{
    document::{
        self as doc, AttestationKind, Duties, Envelope, Hash, KeyId, OperatorKey, RecoveryKey,
        RecoveryRole, Roster,
    },
    testkit::*,
};
use aws_lc_rs::signature::PqdsaKeyPair;
use std::collections::BTreeSet;

pub(crate) const MODEL_SEED: u64 = super::tests::PROPERTY_SEED;
pub(crate) const MODEL_CASES: usize = 48;
const STEPS: usize = 14;
const MEMBERS: usize = 5;
const ORDERS: usize = 3;
/// Machines a history draws from. Only their key ids are used.
const MACHINES: u8 = 7;
/// Ids of keys nobody holds, removed in bulk in a flood history.
const FLOOD: usize = 4000;

// ------------------------------------------------------------- the world

/// A roster the generator made, with the epoch starts its proof carries.
struct Node {
    frame: Vec<u8>,
    hash: Hash,
    roster: Roster,
    /// Indices of this roster's epoch starts, from the first roster; the
    /// node itself is last when it starts an epoch.
    starters: Vec<usize>,
    /// Built to break a rule. Offered, never built upon.
    invalid: bool,
    /// An epoch start the standby signed.
    by_standby: bool,
}

struct World {
    nodes: Vec<Node>,
    /// Every recovery-level key any history may name, with its pair.
    keys: Vec<PqdsaKeyPair>,
}

impl World {
    fn proof(&self, i: usize) -> Vec<&[u8]> {
        let n = &self.nodes[i];
        let mut frames: Vec<&[u8]> = n
            .starters
            .iter()
            .map(|s| self.nodes[*s].frame.as_slice())
            .collect();
        if n.starters.last() != Some(&i) {
            frames.push(&n.frame);
        }
        frames
    }

    fn pair(&self, key: &doc::PublicKey) -> &PqdsaKeyPair {
        self.keys.iter().find(|k| public(k) == *key).unwrap()
    }

    fn push(&mut self, frame: Vec<u8>, parent: Option<usize>, starts: bool, invalid: bool) {
        let roster = Roster::parse(Envelope::split(&frame).unwrap().body).unwrap();
        let mut starters = parent.map_or_else(Vec::new, |p| self.nodes[p].starters.clone());
        let i = self.nodes.len();
        if starts || parent.is_none() {
            starters.push(i);
        }
        self.nodes.push(Node {
            hash: hash_of(&frame),
            frame,
            roster,
            starters,
            invalid,
            by_standby: false,
        });
    }
}

fn machine_ids() -> Vec<KeyId> {
    (0..MACHINES).map(|i| id(&seeded(0x60 + i))).collect()
}

fn members_of(ids: &[KeyId], all: &[KeyId]) -> Vec<doc::Member> {
    ids.iter()
        .map(|k| {
            let i = all.iter().position(|m| m == k).unwrap();
            member(
                *k,
                &format!("m{i}"),
                if i == 0 { Duties::KEEPER } else { 0 },
            )
        })
        .collect()
}

fn fake(tag: usize) -> Vec<KeyId> {
    (0..FLOOD)
        .map(|i| {
            let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
            c.update(b"koi-certmesh/test-fake-key/v1\0");
            c.update(&(tag as u64).to_be_bytes());
            c.update(&(i as u64).to_be_bytes());
            c.finish().as_ref().try_into().unwrap()
        })
        .collect()
}

/// A history: operator removals and additions, forks, epoch starts by the
/// recovery key or a standby that restore, carry or leave out removals,
/// replaced recovery keys, added and retired standbys, and rosters built
/// to break the epoch-start rules. In a flood history operator rosters
/// also remove thousands of keys nobody holds.
fn history(rng: &mut Rng, flood: bool) -> World {
    let operators = [seeded(0x21), seeded(0x22)];
    let mut world = World {
        nodes: Vec::new(),
        keys: vec![seeded(0x11), seeded(0x12)],
    };
    let all = machine_ids();
    let mut genesis_auth = authority(&world.keys[0], &[&operators[0], &operators[1]]);
    genesis_auth
        .operators
        .sort_by_key(|o: &OperatorKey| o.key.id());
    let genesis = roster(
        genesis_head(T0),
        genesis_auth,
        members_of(&all[..1], &all),
        vec![],
    );
    let frame = sign(&genesis, &world.keys[0]);
    let pin = hash_of(&frame);
    world.push(frame, None, true, false);

    for step in 0..STEPS {
        let valid: Vec<usize> = (0..world.nodes.len())
            .filter(|i| !world.nodes[*i].invalid)
            .collect();
        let p = valid[rng.below(valid.len() as u64) as usize];
        let parent = &world.nodes[p];
        let anchor = &world.nodes[*parent.starters.last().unwrap()];
        let anchor_frame = anchor.frame.clone();
        let anchor_number = anchor.roster.head.number;
        let anchor_by_standby = anchor.by_standby;
        let auth = anchor.roster.authority.clone();
        let head = parent.roster.head;
        let mut members: Vec<KeyId> = parent.roster.members.iter().map(|m| m.key).collect();
        let parent_removed: Vec<KeyId> = parent
            .roster
            .removed
            .iter()
            .filter(|k| all.contains(k))
            .copied()
            .collect();
        let parent_frame = parent.frame.clone();
        let number = head.number + 1 + rng.below(2);
        let link = |epoch| {
            linked_head(
                epoch,
                number,
                T0 + number,
                pin,
                hash_of(&parent_frame),
                hash_of(&anchor_frame),
            )
        };

        if rng.below(10) < 6 {
            // Within the epoch: an operator removes or adds a machine.
            let mut removed = parent_removed.clone();
            let c = all[rng.below(all.len() as u64) as usize];
            if members.contains(&c) && members.len() > 1 && rng.below(3) != 0 {
                members.retain(|k| *k != c);
                removed.push(c);
            } else if !members.contains(&c) && !removed.contains(&c) {
                members.push(c);
            }
            if flood && rng.below(3) != 0 {
                removed.extend(fake(step * 1000 + world.nodes.len()));
            }
            let mut r = roster(
                link(head.epoch),
                auth.clone(),
                members_of(&members, &all),
                removed,
            );
            let signer = &operators[rng.below(2) as usize];
            let real = r.removed.iter().position(|k| all.contains(k));
            let pick = rng.below(12);
            if pick == 1 {
                // Numbered past the step from its anchor.
                r.head.number = anchor_number + MAX_NUMBER_STEP + 1;
                world.push(sign(&r, signer), Some(p), false, true);
            } else if let (0, Some(at)) = (pick, real) {
                // R16: an operator roster that restores.
                let back = r.removed.remove(at);
                r.members.extend(members_of(&[back], &all));
                r.restored = vec![back];
                r.normalize();
                let f = sign(&r, signer);
                world.push(f, Some(p), false, true);
            } else {
                world.push(sign(&r, signer), Some(p), false, false);
            }
            continue;
        }

        // An epoch start. What it restores, and which removals it carries.
        let mut restored = Vec::new();
        for k in &parent_removed {
            if rng.below(2) == 0 {
                restored.push(*k);
                if !members.contains(k) {
                    members.push(*k);
                }
            }
        }
        let carried: Vec<KeyId> = match rng.below(3) {
            0 => vec![],
            1 => parent_removed
                .iter()
                .filter(|k| !restored.contains(k))
                .copied()
                .collect(),
            _ => parent_removed
                .iter()
                .filter(|k| !restored.contains(k))
                .step_by(2)
                .copied()
                .collect(),
        };
        members.retain(|k| !carried.contains(k));
        if members.is_empty() {
            members.push(all[0]);
        }
        let root = auth.recovery[0].key.clone();
        let standby = auth.recovery.get(1).map(|k| k.key.clone());
        let mut recovery = auth.recovery.clone();
        let mut new_root = None;
        let change = rng.below(6);
        match change {
            0 => {
                // Replace the recovery key with a new one.
                let k = seeded(0x70 + (world.keys.len() as u8));
                recovery[0].key = public(&k);
                new_root = Some(world.keys.len());
                world.keys.push(k);
            }
            1 if standby.is_none() => recovery.push(RecoveryKey {
                role: RecoveryRole::Standby,
                key: public(&world.keys[1]),
            }),
            2 if standby.is_some() => {
                recovery.truncate(1);
            }
            _ => {}
        }
        let changed = recovery != auth.recovery;
        let mut a = auth.clone();
        a.recovery = recovery;
        let mut r = roster(link(head.epoch + 1), a, members_of(&members, &all), carried);
        r.restored = restored;
        r.normalize();
        let body = r.encode();
        let k4 = |i: usize| new_recovery_signature(&body, &world.keys[i]);
        // The signer: the recovery key, or a standby for an epoch start
        // that changes no key.
        let by_standby = !changed && standby.is_some() && !anchor_by_standby && rng.below(2) == 0;
        let signer = if by_standby {
            world.pair(standby.as_ref().unwrap())
        } else {
            world.pair(&root)
        };
        let extra: Vec<_> = new_root.map(k4).into_iter().collect();
        let frame = sign_with(&r, signer, extra.clone());
        world.push(frame, Some(p), true, false);
        world.nodes.last_mut().unwrap().by_standby = by_standby;

        // On a standby's epoch, often: the standby starts the next one too.
        if let Some(s) = standby.as_ref().filter(|_| anchor_by_standby && !changed)
            && rng.below(2) == 0
        {
            let f = sign_with(&r, world.pair(s), extra.clone());
            world.push(f, Some(p), true, true);
        }
        // Now and then, a roster built to break a rule of 3.5.
        match rng.below(5) {
            0 if changed && standby.is_some() => {
                // R19: a standby changes the recovery-level keys.
                let f = sign_with(&r, world.pair(standby.as_ref().unwrap()), extra);
                world.push(f, Some(p), true, true);
            }
            1 if new_root.is_some() => {
                // R19: a new recovery key that does not sign.
                let f = sign(&r, world.pair(&root));
                world.push(f, Some(p), true, true);
            }
            4 if !changed => {
                // An epoch start numbered past the step from its anchor.
                let mut far = r.clone();
                far.head.number = anchor_number + MAX_NUMBER_STEP + 1;
                let f = sign(&far, world.pair(&root));
                world.push(f, Some(p), true, true);
            }
            2 if new_root.is_some() => {
                // R17: the replaced key starts the epoch after.
                let i = world.nodes.len() - 1;
                let next = roster(
                    linked_head(
                        head.epoch + 2,
                        number + 1,
                        T0 + number + 1,
                        pin,
                        hash_of(&world.nodes[i].frame),
                        hash_of(&world.nodes[i].frame),
                    ),
                    r.authority.clone(),
                    members_of(&members, &all),
                    vec![],
                );
                let f = sign(&next, world.pair(&root));
                world.push(f, Some(i), true, true);
            }
            _ => {}
        }
    }
    world
}

// ------------------------------------------------------------- the model

/// One plain member: what format 3.7 says it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Member {
    /// Hashes of the held proof's epoch starts.
    starts: Vec<Hash>,
    roster: Hash,
    epoch: u64,
    number: u64,
    checkpoint: Hash,
    memory: BTreeSet<KeyId>,
}

#[derive(Debug, PartialEq, Eq)]
enum Said {
    Adopted {
        removed: BTreeSet<KeyId>,
        forgotten: BTreeSet<KeyId>,
        refused: BTreeSet<KeyId>,
    },
    Ignored,
    Invalid(&'static str),
}

/// Format 3.5 for the rules a history can break, in plain steps.
fn model_verify(frames: &[&[u8]]) -> Result<(), &'static str> {
    let mut anchor = Roster::parse(Envelope::split(frames[0]).unwrap().body).unwrap();
    let mut anchor_by = RecoveryRole::Recovery;
    for (n, f) in frames.iter().enumerate().skip(1) {
        let env = Envelope::split(f).unwrap();
        let roster = Roster::parse(env.body).unwrap();
        let sig = env.only(AttestationKind::Signature)[0];
        let k4 = env.only(AttestationKind::NewRecovery);
        let message = env.signed_message();
        let step = roster.head.number.checked_sub(anchor.head.number);
        if !matches!(step, Some(s) if (1..=MAX_NUMBER_STEP).contains(&s)) {
            return Err("number-range");
        }
        if roster.head.epoch == anchor.head.epoch + 1 {
            let Some(key) = anchor
                .authority
                .recovery
                .iter()
                .find(|k| k.key.id() == sig.id)
            else {
                return Err("signer");
            };
            if key.role == RecoveryRole::Standby && anchor_by == RecoveryRole::Standby {
                return Err("standby-anchor");
            }
            verify_signature(&key.key, &message, &sig.bytes).map_err(|f| f.0)?;
            let role = key.role;
            let before = &anchor.authority.recovery;
            let after = &roster.authority.recovery;
            if before != after && key.role != RecoveryRole::Recovery {
                return Err("recovery-change-signer");
            }
            if after[0].key != before[0].key {
                if k4.is_empty() {
                    return Err("new-recovery-missing");
                }
                let m = doc::signing_message_with(doc::label::ROSTER_NEW_RECOVERY, env.body);
                verify_signature(&after[0].key, &m, &k4[0].bytes).map_err(|f| f.0)?;
            } else if !k4.is_empty() {
                return Err("attestation-set");
            }
            anchor = roster;
            anchor_by = role;
        } else {
            assert_eq!(n, frames.len() - 1, "a generated proof");
            if !anchor
                .authority
                .operators
                .iter()
                .any(|o| o.key.id() == sig.id)
            {
                return Err("signer");
            }
            if !roster.restored.is_empty() {
                return Err("restore-outside-epoch-start");
            }
        }
    }
    Ok(())
}

/// Whether the roster hashed `a` at (epoch, number) outranks `b`'s.
fn outranks(a: (u64, u64, Hash), b: (u64, u64, Hash)) -> bool {
    if a.0 != b.0 {
        return a.0 > b.0;
    }
    if a.1 != b.1 {
        return a.1 > b.1;
    }
    a.2 < b.2
}

fn recovery_keys(r: &Roster) -> Vec<&doc::PublicKey> {
    r.authority.recovery.iter().map(|k| &k.key).collect()
}

/// Format 3.8, steps 1 to 5.
fn model_offer(world: &World, m: &Member, i: usize) -> (Member, Said) {
    let frames = world.proof(i);
    if let Err(f) = model_verify(&frames) {
        return (m.clone(), Said::Invalid(f));
    }
    let node = &world.nodes[i];
    let offered = (node.roster.head.epoch, node.roster.head.number, node.hash);
    if !outranks(offered, (m.epoch, m.number, m.roster)) {
        return (m.clone(), Said::Ignored);
    }
    let starts: Vec<Hash> = node.starters.iter().map(|s| world.nodes[*s].hash).collect();
    if !starts.contains(&m.checkpoint) {
        return (m.clone(), Said::Invalid("retired-recovery"));
    }
    let mut checkpoint = m.checkpoint;
    let mut memory = m.memory.clone();
    let mut last_new = None;
    for (n, s) in node.starters.iter().enumerate() {
        let e = &world.nodes[*s];
        if m.starts.contains(&e.hash) {
            continue;
        }
        let r = &e.roster;
        let mut kept = BTreeSet::new();
        for k in &memory {
            let listed = r.members.iter().any(|x| x.key == *k);
            let carried = r.removed.contains(k);
            if listed || carried {
                kept.insert(*k);
            }
        }
        memory = kept;
        for k in &r.restored {
            memory.remove(k);
        }
        for k in &r.removed {
            memory.insert(*k);
        }
        let before = &world.nodes[node.starters[n - 1]].roster;
        let after = recovery_keys(r);
        if recovery_keys(before).iter().any(|k| !after.contains(k)) {
            checkpoint = e.hash;
        }
        last_new = Some(e.hash);
    }
    if last_new != Some(node.hash) {
        for k in &node.roster.removed {
            memory.insert(*k);
        }
    }
    if memory.len() > MAX_REMEMBERED {
        return (m.clone(), Said::Invalid("removal-limit"));
    }
    let removed = memory.difference(&m.memory).copied().collect();
    let forgotten = m.memory.difference(&memory).copied().collect();
    let refused = node
        .roster
        .members
        .iter()
        .map(|x| x.key)
        .filter(|k| memory.contains(k))
        .collect();
    let next = Member {
        starts,
        roster: node.hash,
        epoch: node.roster.head.epoch,
        number: node.roster.head.number,
        checkpoint,
        memory,
    };
    (
        next,
        Said::Adopted {
            removed,
            forgotten,
            refused,
        },
    )
}

fn model_start(world: &World, checkpoint: Hash) -> Member {
    let g = &world.nodes[0];
    Member {
        starts: vec![g.hash],
        roster: g.hash,
        epoch: 0,
        number: 0,
        checkpoint,
        memory: BTreeSet::new(),
    }
}

fn model_listed(world: &World, m: &Member) -> BTreeSet<KeyId> {
    let node = world.nodes.iter().find(|n| n.hash == m.roster).unwrap();
    node.roster
        .members
        .iter()
        .map(|x| x.key)
        .filter(|k| !m.memory.contains(k))
        .collect()
}

// ------------------------------------------------------------- the checks

fn said(r: &super::Result<super::Judged>) -> Said {
    let set = |v: &Vec<KeyId>| v.iter().copied().collect();
    match r {
        Ok(j) => match &j.outcome {
            Outcome::Adopted {
                removed,
                forgotten,
                refused,
            } => Said::Adopted {
                removed: set(removed),
                forgotten: set(forgotten),
                refused: set(refused),
            },
            Outcome::Ignored => Said::Ignored,
        },
        Err(f) => Said::Invalid(f.0),
    }
}

fn starts_of(h: &Held) -> Vec<Hash> {
    h.proof.starters.iter().map(|s| s.hash).collect()
}

/// Property 5: the library holds what the model holds.
fn same(world: &World, h: &Held, m: &Member, what: &str) {
    assert_eq!(h.current().hash, m.roster, "{what}: roster");
    assert_eq!(h.checkpoint, m.checkpoint, "{what}: checkpoint");
    assert_eq!(starts_of(h), m.starts, "{what}: epoch starts");
    assert_eq!(h.removed, m.memory, "{what}: remembered removals");
    let listed: BTreeSet<KeyId> = h
        .current()
        .roster
        .members
        .iter()
        .map(|x| x.key)
        .filter(|k| h.lists(k))
        .collect();
    assert_eq!(listed, model_listed(world, m), "{what}: accepted machines");
}

/// Delivers `order` to one member through the library and the model, and
/// checks properties 3, 4 and 5 after every offer. Returns the end state.
fn deliver(
    world: &World,
    rng: &mut Rng,
    checkpoint: Option<Hash>,
    order: &[usize],
    what: &str,
) -> (Held, usize) {
    let pin = world.nodes[0].hash;
    let mut h = Held::joining(pin, &world.nodes[0].frame, checkpoint).unwrap();
    let mut m = model_start(world, checkpoint.unwrap_or(pin));
    let mut adopted = 0;
    for &i in order {
        let judged = h.judge(&world.proof(i));
        let (next, expect) = model_offer(world, &m, i);
        assert_eq!(said(&judged), expect, "{what}: offer of roster {i}");
        if let Ok(j) = judged {
            let before = h.clone();
            // The node saves `j.next`, then adopts it.
            h = j.next;
            if matches!(j.outcome, Outcome::Adopted { .. }) {
                adopted += 1;
                // Property 3: never a lower roster, and never one that
                // does not descend from the checkpoint.
                assert!(h.current().rank > before.current().rank, "{what}: lower");
                assert!(
                    starts_of(&h).contains(&before.checkpoint),
                    "{what}: not through the checkpoint"
                );
                // Property 4: a removal is forgotten only by an epoch start
                // that restores it or neither lists nor carries it.
                let new_starts: Vec<&Roster> = h
                    .proof
                    .starters
                    .iter()
                    .filter(|s| !starts_of(&before).contains(&s.hash))
                    .map(|s| &s.roster)
                    .collect();
                for k in before.removed.difference(&h.removed) {
                    assert!(
                        new_starts.iter().any(|r| r.restored.contains(k)
                            || (r.member(k).is_none() && !r.removed.contains(k))),
                        "{what}: forgot a removal without cause"
                    );
                }
            }
        }
        assert!(h.removed.len() <= MAX_REMEMBERED, "{what}: over the limit");
        m = next;
        same(world, &h, &m, what);
        if rng.below(8) == 0 {
            // A restart takes back exactly what was saved.
            let frames = h.proof.frames();
            let refs: Vec<&[u8]> = frames.iter().map(|f| &f[..]).collect();
            h = Held::restore(pin, &refs, h.checkpoint, h.removed.clone()).unwrap();
            same(world, &h, &m, &format!("{what}, restarted"));
        }
    }
    (h, adopted)
}

fn rank_of(world: &World, i: usize) -> Rank {
    let n = &world.nodes[i];
    (
        n.roster.head.epoch,
        n.roster.head.number,
        std::cmp::Reverse(n.hash),
    )
}

#[test]
fn the_five_properties_hold_against_a_plain_model() {
    let mut rng = Rng(MODEL_SEED);
    let mut tally = [0usize; 10];
    for case in 0..MODEL_CASES {
        let flood = case % 8 == 7;
        let world = history(&mut rng, flood);
        let what = format!("case {case}");
        let pin = world.nodes[0].hash;
        let valid: Vec<usize> = (0..world.nodes.len())
            .filter(|i| !world.nodes[*i].invalid)
            .collect();

        let key = |i: usize| {
            let n = &world.nodes[i];
            (n.roster.head.epoch, n.roster.head.number, n.hash)
        };
        // Property 1: the order is total, and the library's rank agrees
        // with the model's order on every pair.
        for &a in &valid {
            let lib = super::Proof::verify(&pin, &world.proof(a))
                .expect("a valid generated proof")
                .roster
                .rank;
            assert_eq!(lib, rank_of(&world, a));
            for &b in &valid {
                if world.nodes[a].hash == world.nodes[b].hash {
                    continue;
                }
                let (ab, ba) = (outranks(key(a), key(b)), outranks(key(b), key(a)));
                assert!(ab ^ ba, "{what}: a tie");
                assert_eq!(ab, rank_of(&world, a) > rank_of(&world, b));
            }
        }

        // Properties 3, 4 and 5: members, a joiner among them, each
        // shown every roster in its own order.
        let setters: BTreeSet<usize> = valid
            .iter()
            .flat_map(|i| world.nodes[*i].starters.windows(2))
            .filter(|w| {
                let after = recovery_keys(&world.nodes[w[1]].roster);
                recovery_keys(&world.nodes[w[0]].roster)
                    .iter()
                    .any(|k| !after.contains(k))
            })
            .map(|w| w[1])
            .collect();
        let checkpoints: Vec<Hash> = setters.iter().map(|i| world.nodes[*i].hash).collect();
        for member in 0..MEMBERS {
            let mut order: Vec<usize> = (1..world.nodes.len()).collect();
            rng.shuffle(&mut order);
            let joiner = member == 0 && !checkpoints.is_empty();
            let checkpoint =
                joiner.then(|| checkpoints[rng.below(checkpoints.len() as u64) as usize]);
            let (_, adopted) = deliver(&world, &mut rng, checkpoint, &order, &what);
            tally[0] += order.len();
            tally[1] += adopted;
        }

        // Property 2: every order of the valid rosters ends at the same
        // one, unless one sets a checkpoint another does not descend from.
        // Only a roster that outranks a checkpoint and does not descend
        // from it can be refused by a member that holds that checkpoint;
        // one ranked below it is ignored there, as it would be anyway.
        let split = setters.iter().any(|c| {
            valid
                .iter()
                .any(|i| !world.nodes[*i].starters.contains(c) && outranks(key(*i), key(*c)))
        });
        let mut ends = BTreeSet::new();
        for _ in 0..ORDERS {
            let mut order: Vec<usize> = valid[1..].to_vec();
            rng.shuffle(&mut order);
            let (h, _) = deliver(&world, &mut rng, None, &order, &what);
            ends.insert(h.current().hash);
        }
        if split {
            tally[2] += 1;
        } else {
            let best = valid
                .iter()
                .copied()
                .max_by_key(|i| rank_of(&world, *i))
                .unwrap();
            assert_eq!(
                ends,
                BTreeSet::from([world.nodes[best].hash]),
                "{what}: orders disagree"
            );
        }

        // What the cases covered, for the ledger.
        for (i, n) in world.nodes.iter().enumerate() {
            if n.invalid {
                match model_verify(&world.proof(i)) {
                    Err("standby-anchor") => tally[8] += 1,
                    Err("number-range") => tally[9] += 1,
                    _ => {}
                }
            }
            tally[3] += usize::from(!n.roster.restored.is_empty() && !n.invalid);
            tally[4] += usize::from(n.invalid);
            tally[5] += usize::from(n.roster.removed.len() >= FLOOD && !n.invalid);
        }
        tally[6] += usize::from(!checkpoints.is_empty());
        tally[7] += world.nodes.len();
    }
    eprintln!(
        "model: {MODEL_CASES} cases, seed {MODEL_SEED:#x}; {} offers, {} adoptions; \
         {} restoring epoch starts, {} rule-breaking rosters, {} flood rosters; \
         {} cases with a replaced or retired recovery-level key, {} of them split; {} rosters; \
         {} standby starts on a standby's epoch, {} rosters numbered out of range",
        tally[0],
        tally[1],
        tally[3],
        tally[4],
        tally[5],
        tally[6],
        tally[2],
        tally[7],
        tally[8],
        tally[9]
    );
    // The generator must reach every kind of case review 11.3 names, and
    // both rules of the 2026-12-18 revision.
    assert!(tally[3] > 0 && tally[4] > 0 && tally[5] > 0 && tally[6] > 0 && tally[2] > 0);
    assert!(tally[8] > 0 && tally[9] > 0);
}
