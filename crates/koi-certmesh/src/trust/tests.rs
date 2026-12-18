//! The shared answer: what a machine holds, its freshness, the stamps it
//! keeps and what it tells the links. The links' own tests show the answer
//! closing and opening connections.

use std::sync::Arc;

use super::*;
use crate::testkit::*;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// A mesh whose second roster lists machines 0 (the keeper) and 1, and a
/// third that removes machine 1.
fn rosters(mesh: &Mesh) -> (Vec<u8>, Vec<u8>) {
    let both = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1]),
        vec![],
        &mesh.operators[0],
    );
    let removes = mesh.successor(
        &mesh.genesis,
        &both,
        2,
        mesh.members(&[0]),
        vec![id(&mesh.machines[1])],
        &mesh.operators[0],
    );
    (both, removes)
}

fn trust(mesh: &Mesh, roster: &[u8], now: u64) -> Arc<Trust> {
    let mut held = Held::found(mesh.pin, &mesh.genesis).unwrap();
    held.offer(&[&mesh.genesis, roster]).unwrap();
    Arc::new(Trust::new(held, now))
}

#[test]
fn a_far_future_stamp_does_not_push_out_the_stamp_that_holds_the_window() {
    let mesh = Mesh::new();
    let keepers = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1]),
        vec![],
        &mesh.operators[0],
    );
    let now = T0 + DAY_MS;
    let t = trust(&mesh, &keepers, now);
    let current = t.held().current().clone();
    let good = stamp(
        mesh.pin,
        &current.bytes,
        &current.roster,
        now,
        &mesh.machines[0],
    );
    t.stamp(&good, now).unwrap();
    for ahead in [1, 2, 3] {
        let future = stamp(
            mesh.pin,
            &current.bytes,
            &current.roster,
            now + ahead * 10 * DAY_MS,
            &mesh.machines[0],
        );
        t.stamp(&future, now).unwrap();
    }
    // The present stamp still holds the window.
    assert_eq!(
        t.view().freshness,
        Freshness::Fresh {
            until_ms: now + DAY_MS
        }
    );
    // Once the clock reaches the newest stamp, it counts.
    let far = now + 30 * DAY_MS;
    t.recheck(far);
    assert_eq!(
        t.view().freshness,
        Freshness::Fresh {
            until_ms: far + DAY_MS
        }
    );
    assert_eq!(t.state.lock().unwrap().stamps.len(), 2);
}

/// R3, the limit the design accepts: a removed keeper can keep a cut-off
/// member on the old roster for one window per stamp. The test measures
/// that span and shows that one contact with any member ends it.
#[tokio::test]
async fn r3_a_removed_keepers_stamp_holds_a_cut_off_member_until_one_contact() {
    let mesh = Mesh::new();
    let keepers = vec![
        member(id(&mesh.machines[0]), "m0", crate::document::Duties::KEEPER),
        member(id(&mesh.machines[1]), "m1", crate::document::Duties::KEEPER),
        member(id(&mesh.machines[2]), "m2", 0),
    ];
    let old = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        keepers.clone(),
        vec![],
        &mesh.operators[0],
    );
    let removes = mesh.successor(
        &mesh.genesis,
        &old,
        2,
        keepers[1..].to_vec(),
        vec![id(&mesh.machines[0])],
        &mesh.operators[0],
    );
    let thief = id(&mesh.machines[0]);
    // Machine 2 is cut off, holding the old roster, long after it was signed.
    let cut_off = trust(&mesh, &old, T0 + 10);
    let later = T0 + 3 * DAY_MS;
    cut_off.recheck(later);
    assert!(!cut_off.view().accepts(&thief));

    // The removed keeper stamps the old roster for it: accepted.
    let current = cut_off.held().current().clone();
    let held_open = stamp(
        mesh.pin,
        &current.bytes,
        &current.roster,
        later,
        &mesh.machines[0],
    );
    cut_off.stamp(&held_open, later).unwrap();
    let view = cut_off.view();
    assert!(view.accepts(&thief), "the accepted limit");
    let Freshness::Fresh { until_ms } = view.freshness else {
        panic!("{:?}", view.freshness)
    };
    let span = until_ms - later;
    assert_eq!(span, DAY_MS, "one window per stamp");
    eprintln!(
        "R3: a removed keeper's stamp keeps a cut-off member on the old roster for {span} ms (one window), until contact"
    );

    // One contact with any member: the newer roster removes the keeper,
    // and its stamps no longer count.
    let outcome = cut_off
        .offer(&[&mesh.genesis, &removes], later + 1)
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Adopted { .. }), "{outcome:?}");
    let view = cut_off.view();
    assert!(!view.accepts(&thief));
    assert!(!view.listed.contains(&thief));
    // Neither the old stamp nor a new one from the removed keeper restores it.
    assert!(cut_off.stamp(&held_open, later + 2).is_err() || !cut_off.view().accepts(&thief));
    let now = cut_off.held().current().clone();
    let fresh_attempt = stamp(
        mesh.pin,
        &now.bytes,
        &now.roster,
        later + 2,
        &mesh.machines[0],
    );
    let _ = cut_off.stamp(&fresh_attempt, later + 2);
    assert!(!cut_off.view().accepts(&thief));
    assert!(
        !cut_off.view().freshness.accepts(),
        "a removed keeper's stamp does not freshen the new roster"
    );
    // An honest keeper's stamp does.
    let honest = stamp(
        mesh.pin,
        &now.bytes,
        &now.roster,
        later + 3,
        &mesh.machines[1],
    );
    cut_off.stamp(&honest, later + 3).unwrap();
    assert!(cut_off.view().accepts(&id(&mesh.machines[2])));
}

/// Review 5.2 item 4: the state an offer leads to is saved before it is
/// acted on, and a failed save changes nothing.
#[tokio::test]
async fn an_offer_is_saved_before_it_is_adopted_and_a_failed_save_changes_nothing() {
    let mesh = Mesh::new();
    let next = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1]),
        vec![],
        &mesh.operators[0],
    );
    let held = crate::chain::Held::found(mesh.pin, &mesh.genesis).unwrap();
    let saved = Arc::new(std::sync::Mutex::new(Vec::new()));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let cell: Arc<std::sync::OnceLock<Arc<Trust>>> = Arc::default();
    let saver: super::Saver = {
        let (saved, fail, cell) = (saved.clone(), fail.clone(), cell.clone());
        Arc::new(move |h: crate::chain::Held| {
            // Nothing has acted on the new roster while it is being saved.
            let before = cell.get().unwrap().view().roster;
            saved.lock().unwrap().push((h.current().hash, before));
            let fail = fail.load(std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if fail {
                    Err("the disk is full".into())
                } else {
                    Ok(())
                }
            })
        })
    };
    let trust = Arc::new(Trust::saving(held, T0, Some(saver)));
    let _ = cell.set(trust.clone());
    assert!(trust.offer(&[&mesh.genesis, &next], T0).await.is_err());
    assert_eq!(
        trust.view().roster,
        mesh.pin,
        "a failed save adopts nothing"
    );
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    trust.offer(&[&mesh.genesis, &next], T0).await.unwrap();
    assert_eq!(trust.view().roster, hash_of(&next));
    let saved = saved.lock().unwrap();
    assert_eq!(saved.len(), 2);
    assert!(
        saved
            .iter()
            .all(|(h, before)| *h == hash_of(&next) && *before == mesh.pin)
    );
}

/// Review 5.2 item 12: a recheck that changes no answer wakes nobody.
#[test]
fn a_recheck_that_changes_no_answer_is_not_a_change() {
    let mesh = Mesh::new();
    let held = crate::chain::Held::found(mesh.pin, &mesh.genesis).unwrap();
    let trust = Trust::new(held, T0);
    let mut changes = trust.subscribe();
    changes.borrow_and_update();
    trust.recheck(T0 + 30_000);
    assert!(!changes.has_changed().unwrap());
}

#[tokio::test]
async fn the_summary_follows_adoptions_and_stamps_and_tells_the_links() {
    let mesh = Mesh::new();
    let (both, removes) = rosters(&mesh);
    let t = trust(&mesh, &both, T0);
    let told = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = told.clone();
    t.on_change(Arc::new(move || {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    let first = t.summary();
    assert_eq!((first.epoch, first.number), (0, 1));
    assert_eq!(first.roster, hash_of(&both));
    // One keeper, with no stamp yet.
    assert_eq!(first.stamps, vec![0]);
    let roster = t.held().current().roster.clone();
    let s = stamp(mesh.pin, &both, &roster, T0 + 5, &mesh.machines[0]);
    t.stamp(&s, T0 + 5).unwrap();
    assert_eq!(t.summary().stamps, vec![T0 + 5]);
    assert!(first.stamps_behind(&t.summary()));
    t.offer(&[&mesh.genesis, &removes], T0 + 6).await.unwrap();
    let after = t.summary();
    assert_eq!(after.number, 2);
    assert!(after.rank() > first.rank());
    // Stamps start empty for the new roster.
    assert_eq!(after.stamps, vec![0]);
    assert_eq!(told.load(std::sync::atomic::Ordering::SeqCst), 2);
    // The summary and the proof behind it are read together.
    let (summary, (proof, stamps)) = t.shown();
    assert_eq!(summary, after);
    assert_eq!(proof.len(), 2);
    assert!(stamps.is_empty());
}

#[test]
fn the_rosters_not_followed_are_the_newest_sixteen() {
    let mesh = Mesh::new();
    let (both, _) = rosters(&mesh);
    let t = trust(&mesh, &both, T0);
    let rivals: Vec<Vec<u8>> = (0..NOT_FOLLOWED as u64 + 1)
        .map(|n| {
            mesh.successor(
                &mesh.genesis,
                &both,
                2 + n,
                mesh.members(&[0]),
                vec![],
                &mesh.operators[1],
            )
        })
        .collect();
    for r in &rivals {
        t.remember_not_followed(&[&mesh.genesis, r]);
        // Remembering one twice keeps one entry.
        t.remember_not_followed(&[&mesh.genesis, r]);
    }
    assert!(!t.not_followed(&hash_of(&rivals[0])));
    assert!(rivals[1..].iter().all(|r| t.not_followed(&hash_of(r))));
    assert_eq!(t.not_followed.lock().unwrap().len(), NOT_FOLLOWED);
}

/// R1: an old roster replayed to a member holding a newer one is ignored,
/// and changes nothing it holds or tells.
#[tokio::test]
async fn r1_an_old_roster_replayed_to_a_member_holding_a_newer_one_is_ignored() {
    let mesh = Mesh::new();
    let (both, removes) = rosters(&mesh);
    let t = trust(&mesh, &removes, T0);
    let before = (t.view(), t.summary());
    let mut changes = t.subscribe();
    changes.borrow_and_update();
    for old in [&both, &mesh.genesis] {
        let frames: Vec<&[u8]> = if old == &mesh.genesis {
            vec![&mesh.genesis]
        } else {
            vec![&mesh.genesis, old]
        };
        assert_eq!(t.offer(&frames, T0).await.unwrap(), Outcome::Ignored);
    }
    assert_eq!((t.view(), t.summary()), before);
    assert!(!changes.has_changed().unwrap());
}

/// R11: a stamp from the future, a clock set back and a clock far ahead
/// are each refused with the reason stated, and acceptance returns when the
/// clock is right. The tolerance is `chain::CLOCK_TOLERANCE_MS`, 5 minutes.
#[tokio::test]
async fn r11_a_future_stamp_a_clock_set_back_and_a_clock_far_ahead_are_refused_with_reasons() {
    let mesh = Mesh::new();
    let (both, _) = rosters(&mesh);
    let signed = T0 + 1;
    let t = trust(&mesh, &both, signed);
    assert!(t.view().freshness.accepts());
    let tolerance = chain::CLOCK_TOLERANCE_MS;

    // A clock set back past the tolerance: the roster is signed later than
    // the clock allows.
    t.recheck(signed - tolerance - 1);
    let f = t.view().freshness;
    assert!(!f.accepts());
    assert_eq!(
        f.reason(),
        "The roster is signed later than this machine's clock allows. This clock may be behind"
    );
    // Within the tolerance it is accepted.
    t.recheck(signed - tolerance);
    assert!(t.view().freshness.accepts());

    // A clock far ahead: past the window, stale, and the reason names the
    // clock.
    t.recheck(signed + 10 * DAY_MS);
    let f = t.view().freshness;
    assert!(matches!(f, Freshness::Stale { .. }));
    assert!(
        f.reason()
            .contains("If this machine's clock is ahead, correct it")
    );
    t.recheck(signed + 10);
    assert!(t.view().freshness.accepts(), "the clock is right again");

    // A stamp from the future, on a machine whose window has ended: kept,
    // not counted, and the refusal says the clock may be behind.
    let late = signed + 2 * DAY_MS;
    t.recheck(late);
    let roster = t.held().current().roster.clone();
    let ahead = stamp(
        mesh.pin,
        &both,
        &roster,
        late + tolerance + 60_000,
        &mesh.machines[0],
    );
    t.stamp(&ahead, late).unwrap();
    let f = t.view().freshness;
    assert!(!f.accepts());
    assert_eq!(
        f.reason(),
        "A keeper stamp is later than this machine's clock allows. This clock may be behind"
    );
    // When the clock reaches it, it counts.
    t.recheck(late + tolerance + 60_000);
    assert!(t.view().freshness.accepts());
}
