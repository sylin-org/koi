use super::*;
use crate::{
    chain::Held,
    document::{Request, Role},
    request::{signed_request, verify_request},
    testkit::*,
};
use std::sync::Arc;

const DEADLINE: u64 = T0 + 3_600_000;

fn held_with(window: Option<JoinWindow>) -> (Mesh, Held) {
    held_in(window, Mode::Automatic)
}

fn held_in(window: Option<JoinWindow>, mode: Mode) -> (Mesh, Held) {
    held_guests(window, mode, vec![])
}

fn held_guests(
    window: Option<JoinWindow>,
    mode: Mode,
    guests: Vec<crate::document::Guest>,
) -> (Mesh, Held) {
    let mesh = Mesh::new();
    let mut r = roster(
        linked_head(
            0,
            1,
            T0 + 1,
            mesh.pin,
            hash_of(&mesh.genesis),
            hash_of(&mesh.genesis),
        ),
        mesh.genesis_roster.authority.clone(),
        mesh.members(&[0, 1]),
        vec![],
    );
    r.guests = guests;
    r.join = window;
    r.mode = mode;
    let frame = sign(&r, &mesh.operators[0]);
    let mut held = Held::found(mesh.pin, &mesh.genesis).unwrap();
    held.offer(&[&mesh.genesis, &frame]).unwrap();
    (mesh, held)
}

fn open(name_address: bool) -> Option<JoinWindow> {
    Some(JoinWindow {
        deadline_ms: DEADLINE,
        cap: 8,
        name_address,
    })
}

fn ask(mesh: &Mesh, seed: u8, name: &str, invite: Option<&Invite>, from: [u8; 4]) -> Waiting {
    let key = seeded(seed);
    let r = Request {
        pin: mesh.pin,
        key: public(&key),
        name: name.into(),
        created_at_ms: T0,
        role: Role::Member,
        web_key: None,
    };
    let frame = signed_request(&r, &key, invite).unwrap();
    Waiting {
        request: verify_request(&mesh.pin, &frame).unwrap(),
        from: IpAddr::from(from),
        port: 0,
        answers: true,
        received_ms: T0,
    }
}

fn issued(secret: u8, name: &str) -> Issued {
    Issued {
        invite: Arc::new(Invite::from_secret(&[secret; 32])),
        name: name.into(),
        used: false,
        window_deadline_ms: Some(DEADLINE),
    }
}

fn verdicts(entries: &[Entry]) -> Vec<(String, std::result::Result<Evidence, String>)> {
    entries
        .iter()
        .map(|e| (e.name.clone(), e.verdict.clone()))
        .collect()
}

#[test]
fn only_a_listed_keeper_inside_an_open_window_takes_requests() {
    let (mesh, held) = held_with(open(false));
    let keeper = id(&mesh.machines[0]);
    let plain = id(&mesh.machines[1]);
    assert!(window(&held, &keeper, T0).is_some());
    assert!(window(&held, &keeper, DEADLINE).is_none(), "ended");
    assert!(window(&held, &plain, T0).is_none(), "not a keeper");
    let (_, closed) = held_with(None);
    assert!(window(&closed, &keeper, T0).is_none(), "no window");
}

#[test]
fn j1_an_invite_used_twice_under_another_name_or_again_is_held_back() {
    let (mesh, held) = held_with(open(false));
    let nas = issued(0x71, "nas");
    let cam = issued(0x72, "cam");
    let printer = issued(0x73, "printer");
    let mut used = issued(0x74, "tv");
    used.used = true;
    let waiting = vec![
        ask(&mesh, 0x51, "nas", Some(&nas.invite), [192, 0, 2, 10]),
        // The same invite string reached two machines.
        ask(&mesh, 0x52, "cam", Some(&cam.invite), [192, 0, 2, 11]),
        ask(&mesh, 0x53, "cam2", Some(&cam.invite), [192, 0, 2, 12]),
        // Issued for "printer", presented as "laptop".
        ask(
            &mesh,
            0x54,
            "laptop",
            Some(&printer.invite),
            [192, 0, 2, 13],
        ),
        ask(&mesh, 0x55, "tv", Some(&used.invite), [192, 0, 2, 14]),
        // An invite this computer never issued, and no other evidence.
        ask(
            &mesh,
            0x56,
            "ghost",
            Some(&Invite::from_secret(&[0x7f; 32])),
            [192, 0, 2, 15],
        ),
    ];
    let given = Given::default();
    let out = verdicts(&review(
        &waiting,
        &[nas, cam, printer, used],
        &given,
        open(false),
        &held,
    ));
    assert_eq!(out[0], ("nas".into(), Ok(Evidence::Invite)));
    for (i, why) in [
        (1, "two requests carry one invite"),
        (2, "two requests carry one invite"),
        (
            3,
            "the invite was issued for printer, the request names laptop",
        ),
        (4, "this invite was already used"),
        (5, "no evidence: unexpected"),
    ] {
        assert_eq!(out[i].1, Err(why.into()), "{}", out[i].0);
    }
}

#[test]
fn a_tag_moved_onto_another_request_does_not_vouch() {
    let (mesh, held) = held_with(open(false));
    let nas = issued(0x71, "nas");
    let real = ask(&mesh, 0x51, "nas", Some(&nas.invite), [192, 0, 2, 10]);
    let mut moved = ask(&mesh, 0x52, "nas", None, [192, 0, 2, 11]);
    moved.request.tag = real.request.tag.clone();
    let out = review(&[moved], &[nas], &Given::default(), open(false), &held);
    assert_eq!(
        out[0].verdict,
        Err("the invite's tag does not match this request".into())
    );
}

#[test]
fn fingerprints_and_phrases_admit_and_say_which() {
    let (mesh, held) = held_with(open(false));
    let a = ask(&mesh, 0x51, "nas", None, [192, 0, 2, 10]);
    let b = ask(&mesh, 0x52, "cam", None, [192, 0, 2, 11]);
    let c = ask(&mesh, 0x53, "tv", None, [192, 0, 2, 12]);
    let given = Given {
        fingerprints: [words::fingerprint(&a.request.body)].into(),
        phrases: [(
            "cam".to_owned(),
            words::phrase(&b.request.body).join("  ").to_uppercase(),
        )]
        .into(),
        expected: BTreeSet::new(),
        everyone: false,
        now_ms: T0,
    };
    let out = verdicts(&review(&[a, b, c], &[], &given, open(false), &held));
    assert_eq!(out[0].1, Ok(Evidence::Fingerprint));
    assert_eq!(out[1].1, Ok(Evidence::Phrase));
    assert_eq!(out[2].1, Err("no evidence: unexpected".into()));
}

/// J5. The limit the design accepts: inside a name-and-address window, an
/// attacker on the LAN who asks first with the expected name, from the
/// expected address, is admitted, and only as the weakest evidence.
#[test]
fn j5_name_and_address_flags_two_askers_and_admits_one_forgery_as_weakest() {
    let (mesh, held) = held_with(open(true));
    let at = IpAddr::from([192, 0, 2, 20]);
    let given = Given {
        expected: [("nas".to_owned(), at)].into(),
        ..Given::default()
    };
    let real = ask(&mesh, 0x51, "nas", None, [192, 0, 2, 20]);
    let forged = ask(&mesh, 0x52, "nas", None, [192, 0, 2, 20]);
    let both = verdicts(&review(
        &[real.clone(), forged.clone()],
        &[],
        &given,
        open(true),
        &held,
    ));
    assert!(
        both.iter()
            .all(|(_, v)| v == &Err("two requests ask for the name nas".into()))
    );
    // The forgery alone: admitted, as the weakest kind.
    let alone = review(&[forged], &[], &given, open(true), &held);
    assert_eq!(alone[0].verdict, Ok(Evidence::NameAddress));
    // The same request, with the option off, is held back.
    let off = review(std::slice::from_ref(&real), &[], &given, open(false), &held);
    assert_eq!(off[0].verdict, Err("no evidence: unexpected".into()));
    // From another address: held back.
    let mut elsewhere = real;
    elsewhere.from = IpAddr::from([192, 0, 2, 21]);
    let moved = review(&[elsewhere], &[], &given, open(true), &held);
    assert_eq!(moved[0].verdict, Err("no evidence: unexpected".into()));
}

/// `invite all`: inside a name-and-address window every request is
/// expected where it came from, so an attacker on the LAN who asks is
/// admitted too, as the weakest kind, unless it takes a name already
/// asked for. Outside such a window, and in manual mode, it admits none.
#[test]
fn invite_all_admits_everyone_shown_as_the_weakest_and_only_in_its_window() {
    let (mesh, held) = held_with(open(true));
    let all = Given {
        everyone: true,
        ..Given::default()
    };
    let nas = ask(&mesh, 0x51, "nas", None, [192, 0, 2, 10]);
    let stranger = ask(&mesh, 0x52, "printer", None, [192, 0, 2, 66]);
    let twin = ask(&mesh, 0x53, "nas", None, [192, 0, 2, 67]);
    let out = verdicts(&review(
        &[nas.clone(), stranger.clone()],
        &[],
        &all,
        open(true),
        &held,
    ));
    assert_eq!(out[0].1, Ok(Evidence::NameAddress));
    assert_eq!(out[1].1, Ok(Evidence::NameAddress));
    let dup = verdicts(&review(&[nas.clone(), twin], &[], &all, open(true), &held));
    assert!(
        dup.iter()
            .all(|(_, v)| v == &Err("two requests ask for the name nas".into()))
    );
    let ordinary = review(std::slice::from_ref(&nas), &[], &all, open(false), &held);
    assert_eq!(ordinary[0].verdict, Err("no evidence: unexpected".into()));
    let (mesh, manual) = held_in(open(true), Mode::Manual);
    let asked = ask(&mesh, 0x51, "nas", None, [192, 0, 2, 10]);
    let refused = review(&[asked], &[], &all, open(true), &manual);
    assert_eq!(
        refused[0].verdict,
        Err("this mesh is in manual mode: it does not admit on name and address".into())
    );
}

/// Review: under `invite all`, a request for the guest issuer's name or a
/// guest's is held back. The roster's name check would otherwise refuse
/// the whole change, the other requests with it.
#[test]
fn invite_all_holds_back_a_request_for_a_reserved_or_guest_name() {
    let gw = crate::document::Guest {
        name: "gw".into(),
        address: IpAddr::from([192, 0, 2, 1]),
        route: crate::document::GuestRoute::Acme,
        account: None,
    };
    let (mesh, held) = held_guests(open(true), Mode::Automatic, vec![gw]);
    let all = Given {
        everyone: true,
        ..Given::default()
    };
    let asks = [
        ask(&mesh, 0x51, "nas", None, [192, 0, 2, 10]),
        ask(&mesh, 0x52, "acme", None, [192, 0, 2, 11]),
        ask(&mesh, 0x53, "gw", None, [192, 0, 2, 12]),
    ];
    let out = verdicts(&review(&asks, &[], &all, open(true), &held));
    assert_eq!(out[0].1, Ok(Evidence::NameAddress));
    assert_eq!(out[1].1, Err("acme is the guest issuer's name".into()));
    assert_eq!(out[2].1, Err("gw is already a guest's name".into()));
}

/// Gate 4: a mesh in manual mode refuses admission on name and address,
/// even inside a window that offers it.
#[test]
fn a_mesh_in_manual_mode_admits_nothing_on_name_and_address() {
    let (mesh, held) = held_in(open(true), Mode::Manual);
    let at = IpAddr::from([192, 0, 2, 20]);
    let given = Given {
        expected: [("nas".to_owned(), at)].into(),
        ..Given::default()
    };
    let alone = review(
        &[ask(&mesh, 0x52, "nas", None, [192, 0, 2, 20])],
        &[],
        &given,
        open(true),
        &held,
    );
    assert_eq!(
        alone[0].verdict,
        Err("this mesh is in manual mode: it does not admit on name and address".into())
    );
}

#[test]
fn a_member_s_name_or_key_cannot_be_asked_for_again() {
    let (mesh, held) = held_with(open(false));
    let fp = |w: &Waiting| words::fingerprint(&w.request.body);
    let same_name = ask(&mesh, 0x51, "m1", None, [192, 0, 2, 10]);
    let same_key = ask(&mesh, 0x32, "fresh", None, [192, 0, 2, 11]);
    let given = Given {
        fingerprints: [fp(&same_name), fp(&same_key)].into(),
        ..Given::default()
    };
    let out = verdicts(&review(
        &[same_name, same_key],
        &[],
        &given,
        open(false),
        &held,
    ));
    assert_eq!(out[0].1, Err("m1 is already a member's name".into()));
    assert_eq!(out[1].1, Err("this key is already a member".into()));
}

#[test]
fn the_desk_keeps_one_request_per_key_up_to_the_cap_and_starts_over_per_window() {
    let (mesh, _) = held_with(open(false));
    let desk = Desk::default();
    let w = JoinWindow {
        deadline_ms: DEADLINE,
        cap: 2,
        name_address: false,
    };
    assert_eq!(
        desk.hold(w, ask(&mesh, 0x51, "a", None, [192, 0, 2, 1])),
        Some(true)
    );
    desk.mark_answers(&id(&seeded(0x51)), true);
    // The same request again keeps what was seen of it.
    assert_eq!(
        desk.hold(w, ask(&mesh, 0x51, "a", None, [192, 0, 2, 1])),
        Some(false)
    );
    assert!(desk.list(Some(DEADLINE))[0].answers);
    assert_eq!(
        desk.hold(w, ask(&mesh, 0x51, "a2", None, [192, 0, 2, 1])),
        Some(true),
        "a different request with the same key replaces it"
    );
    assert_eq!(
        desk.hold(w, ask(&mesh, 0x52, "b", None, [192, 0, 2, 2])),
        Some(true)
    );
    assert_eq!(
        desk.hold(w, ask(&mesh, 0x53, "c", None, [192, 0, 2, 3])),
        None,
        "cap"
    );
    assert_eq!(desk.list(Some(DEADLINE)).len(), 2);
    let next = JoinWindow {
        deadline_ms: DEADLINE + 1,
        ..w
    };
    assert_eq!(
        desk.hold(next, ask(&mesh, 0x53, "c", None, [192, 0, 2, 3])),
        Some(true)
    );
    assert!(
        desk.list(Some(DEADLINE)).is_empty(),
        "the old window's list is gone"
    );
    assert_eq!(
        desk.list(Some(DEADLINE + 1)).len(),
        1,
        "a new window starts a new list"
    );
    assert!(desk.list(None).is_empty(), "no window, no list");
}

/// J2: the measured cost of one phrase derivation, and what a search for
/// a second request with the same 44-bit phrase costs at that rate.
#[test]
fn j2_a_search_for_a_look_alike_request_costs_over_1000_core_years() {
    let (mesh, _) = held_with(open(false));
    let body = ask(&mesh, 0x51, "nas", None, [192, 0, 2, 1]).request.body;
    let runs = 3;
    let start = std::time::Instant::now();
    for _ in 0..runs {
        std::hint::black_box(words::phrase(&body));
    }
    let per = start.elapsed().as_secs_f64() / f64::from(runs);
    let bits = (words::PHRASE_WORDS * 11) as i32;
    let core_years = 2f64.powi(bits) * per / (365.25 * 24.0 * 3600.0);
    println!(
        "J2: {per:.4} s per derivation on one core; 2^{bits} derivations = {core_years:.0} core-years"
    );
    assert!(core_years > 1000.0, "{core_years} core-years");
}

/// Review section 9, finding 1: a phrase admits only the request that asks
/// for the name it was given for, and a phrase that matches nothing is
/// named.
#[test]
fn a_phrase_admits_only_the_name_it_was_given_for() {
    let (mesh, held) = held_with(open(false));
    let b = ask(&mesh, 0x52, "cam", None, [192, 0, 2, 11]);
    let c = ask(&mesh, 0x53, "tv", None, [192, 0, 2, 12]);
    let cams = words::phrase(&b.request.body).join(" ");
    // cam's phrase given for tv: it admits neither.
    let given = Given {
        phrases: [
            ("tv".to_owned(), cams.clone()),
            ("printer".to_owned(), cams),
        ]
        .into(),
        ..Given::default()
    };
    let waiting = [b, c];
    let out = verdicts(&review(&waiting, &[], &given, open(false), &held));
    assert_eq!(out[0].1, Err("no evidence: unexpected".into()));
    assert_eq!(
        out[1].1,
        Err("the phrase given for tv does not match this request".into())
    );
    assert_eq!(
        unmatched_phrases(&waiting, &given),
        vec!["printer".to_owned()]
    );
}

/// J1, "after the window" (review section 9, finding 2): an invite admits
/// only inside the window it was issued in, and before its deadline.
#[test]
fn an_invite_admits_only_in_its_own_window() {
    let nas = issued(0x11, "nas");
    let closed = Err("the invite's join window has closed; issue a new one".into());
    let verdict = |window: Option<JoinWindow>, now_ms: u64, i: &Issued| {
        let (mesh, held) = held_with(window);
        let w = ask(&mesh, 0x51, "nas", Some(&i.invite), [192, 0, 2, 10]);
        let given = Given {
            now_ms,
            ..Given::default()
        };
        verdicts(&review(
            &[w],
            std::slice::from_ref(i),
            &given,
            window,
            &held,
        ))[0]
            .1
            .clone()
    };
    assert_eq!(verdict(open(false), T0, &nas), Ok(Evidence::Invite));
    assert_eq!(
        verdict(open(false), DEADLINE, &nas),
        closed,
        "past the deadline"
    );
    let later = Some(JoinWindow {
        deadline_ms: DEADLINE + 1,
        ..open(false).unwrap()
    });
    assert_eq!(verdict(later, T0, &nas), closed, "another window");
    let unbound = Issued {
        window_deadline_ms: None,
        ..nas
    };
    assert_eq!(verdict(open(false), T0, &unbound), closed);
}
