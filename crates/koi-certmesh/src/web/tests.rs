//! Phase 7: the web branch's hostile cases and the gate lines that hold
//! in-crate, with an injected clock and an independent RFC 5280 validator
//! (rustls-webpki) standing in for "normal validation". Every key here is
//! generated for the test; the words come from a fixed entropy labelled as
//! a test value. The installed lines (real browsers, the OS resolver and
//! trust store) run in the Linux lab, `scripts/lab/certmesh-web.sh`.

use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD};

use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use super::*;
use crate::{
    document::{Duties, Mode, Roster},
    testkit::{self, Mesh, authority, genesis_head, member, roster},
    words::Secret,
};

const DAY_MS: u64 = 86_400_000;

/// TEST words: a fixed entropy, never a real mesh's.
fn test_words() -> Secret {
    Secret::from_entropy([0x5a; 32])
}

/// A mesh of `n` members named a, b, c...; the first `keepers` are keepers.
/// Founded with the web branch at `now`; every member's web key and each
/// keeper's renewal key made here.
struct Web {
    roster: Roster,
    suffix_key: Vec<u8>,
    keys: Vec<Vec<u8>>,
    renewal: BTreeMap<KeyId, Vec<u8>>,
}

fn name(i: usize) -> String {
    ((b'a' + i as u8) as char).to_string()
}

fn mesh(n: usize, keepers: usize, mode: Mode, now: u64) -> Web {
    let m = Mesh::new();
    let members: Vec<_> = (0..n)
        .map(|i| {
            member(
                testkit::id(&testkit::seeded(0x40 + i as u8)),
                &name(i),
                if i < keepers { Duties::KEEPER } else { 0 },
            )
        })
        .collect();
    let mut r = roster(
        genesis_head(now),
        authority(&m.recovery, &[&m.operators[0]]),
        members,
        vec![],
    );
    r.mode = mode;
    let keys: Vec<Vec<u8>> = (0..n)
        .map(|_| pki::generate_key().unwrap().to_vec())
        .collect();
    let suffix_key = found_first(&mut r, &test_words(), None, None, now)
        .unwrap()
        .to_vec();
    let web_keys: BTreeMap<KeyId, Point> = r
        .members
        .iter()
        .map(|m| {
            let i = (m.name.as_bytes()[0] - b'a') as usize;
            (m.key, pki::point_of(&keys[i]).unwrap())
        })
        .collect();
    let renewal: BTreeMap<KeyId, Vec<u8>> = r
        .keepers()
        .map(|m| (m.key, pki::generate_key().unwrap().to_vec()))
        .collect();
    let renewal_points = renewal
        .iter()
        .map(|(k, v)| (*k, pki::point_of(v).unwrap()))
        .collect();
    let base = r.clone();
    at_approval(
        &base,
        &mut r,
        &ApprovalWeb {
            suffix_key: &suffix_key,
            web_keys: &web_keys,
            renewal_keys: &renewal_points,
            guest_keys: &BTreeMap::new(),
            burned: &pki::Burned::default(),
            now_ms: now,
        },
    )
    .unwrap();
    Web {
        roster: r,
        suffix_key,
        keys,
        renewal,
    }
}

impl Web {
    fn key_of(&self, i: usize) -> KeyId {
        self.roster
            .members
            .iter()
            .find(|m| m.name == name(i))
            .unwrap()
            .key
    }
    fn point(&self, i: usize) -> Point {
        pki::point_of(&self.keys[i]).unwrap()
    }
    fn chain(&self, i: usize) -> Chain {
        Chain {
            authority: self
                .roster
                .member(&self.key_of(i))
                .unwrap()
                .web
                .clone()
                .unwrap(),
            renewal: None,
        }
    }
    /// An approval at `now` that makes `edit`.
    fn approve(&mut self, now: u64, edit: impl FnOnce(&mut Roster)) -> Vec<Value> {
        self.approve_renewing(now, &[], edit)
    }
    /// An approval at which the keepers numbered in `renewing` give a new
    /// renewal key, as they do when a removal asks them (review H5).
    fn approve_renewing(
        &mut self,
        now: u64,
        renewing: &[usize],
        edit: impl FnOnce(&mut Roster),
    ) -> Vec<Value> {
        let mut renewal_keys = BTreeMap::new();
        for &k in renewing {
            let key = pki::generate_key().unwrap().to_vec();
            renewal_keys.insert(self.key_of(k), pki::point_of(&key).unwrap());
            self.renewal.insert(self.key_of(k), key);
        }
        let base = self.roster.clone();
        edit(&mut self.roster);
        at_approval(
            &base,
            &mut self.roster,
            &ApprovalWeb {
                suffix_key: &self.suffix_key,
                web_keys: &BTreeMap::new(),
                renewal_keys: &renewal_keys,
                guest_keys: &BTreeMap::new(),
                burned: &pki::Burned::default(),
                now_ms: now,
            },
        )
        .unwrap()
    }
    /// Keeper `k` signs for member `i`'s web key, as over its link.
    fn keeper_signs(
        &self,
        k: usize,
        i: usize,
        asked: &[String],
        now: u64,
    ) -> std::result::Result<Chain, String> {
        let keeper = self.key_of(k);
        let der = keeper_signs(
            &self.roster,
            &keeper,
            &self.renewal[&keeper],
            &self.key_of(i),
            &self.point(i),
            asked,
            now,
            &burned(&self.roster),
        )?;
        Ok(Chain {
            authority: der,
            renewal: self.roster.member(&keeper).unwrap().renewal.clone(),
        })
    }
}

/// The keys a keeper's roster burns, as its branch computes them from what
/// the roster carries.
fn burned(r: &Roster) -> pki::Burned {
    pki::Burned::of(
        &revoked(r),
        r.members
            .iter()
            .flat_map(|m| [&m.web, &m.renewal, &m.guest])
            .flatten()
            .map(Vec::as_slice),
    )
}

/// "Normal validation": webpki with the web root as the only anchor, the
/// chain's authorities as intermediates, and the revocation list when
/// `crl` (a device without Koi that fetched it).
fn validates(r: &Roster, chain: &Chain, leaf: &[u8], host: &str, now: u64, crl: bool) -> bool {
    let web = r.authority.web.as_ref().unwrap();
    let root = CertificateDer::from(web.root.clone());
    let anchors = [webpki::anchor_from_trusted_cert(&root).unwrap()];
    let mut inter = vec![CertificateDer::from(chain.authority.clone())];
    if let Some(renewal) = &chain.renewal {
        inter.push(CertificateDer::from(renewal.clone()));
    }
    inter.push(CertificateDer::from(web.authority.clone()));
    let leaf = CertificateDer::from(leaf.to_vec());
    let Ok(ee) = webpki::EndEntityCert::try_from(&leaf) else {
        return false;
    };
    let list = r.revocations.as_ref().filter(|_| crl).map(|l| {
        webpki::CertRevocationList::from(webpki::OwnedCertRevocationList::from_der(l).unwrap())
    });
    let lists: Vec<&webpki::CertRevocationList<'_>> = list.iter().collect();
    let revocation = (!lists.is_empty()).then(|| {
        webpki::RevocationOptionsBuilder::new(&lists)
            .unwrap()
            .with_depth(webpki::RevocationCheckDepth::Chain)
            .with_status_policy(webpki::UnknownStatusPolicy::Allow)
            .build()
    });
    let time = UnixTime::since_unix_epoch(std::time::Duration::from_millis(now));
    let path = ee.verify_for_usage(
        &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
        &anchors,
        &inter,
        time,
        webpki::KeyUsage::server_auth(),
        revocation,
        None,
    );
    let name = ServerName::try_from(host.to_owned()).unwrap();
    path.is_ok() && ee.verify_is_valid_for_subject_name(&name).is_ok()
}

/// A certificate member `i`'s authority in `chain` issues for `names`.
fn leaf_for(w: &Web, chain: &Chain, i: usize, names: &[&str], now: u64) -> Vec<u8> {
    let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    pki::certificate(
        &chain.authority,
        &w.keys[i],
        &names,
        false,
        now,
        CERTIFICATE,
    )
    .unwrap()
    .0
}

/// W1, W2 and Gate 7 line 7 under an independent validator: a machine
/// authority's certificate validates for its own name and the services
/// beneath it, and is refused for a name outside the suffix, another
/// machine's name and the bare suffix, whether the approval or a keeper
/// signed the authority. (IP addresses: rcgen will not put one in a DNS
/// name, and the excluded ranges are checked by the real clients in the
/// Linux lab.)
#[test]
fn w1_w2_a_machine_authority_issues_only_its_own_names() {
    let now = testkit::T0;
    let w = mesh(3, 1, Mode::Automatic, now);
    let suffix = w.roster.authority.suffix.clone();
    let by_keeper = w.keeper_signs(0, 1, &[], now).unwrap();
    for chain in [w.chain(1), by_keeper] {
        let own = format!("b.{suffix}");
        let leaf = leaf_for(&w, &chain, 1, &[&own, &format!("*.{own}")], now);
        assert!(validates(&w.roster, &chain, &leaf, &own, now, true));
        assert!(validates(
            &w.roster,
            &chain,
            &leaf,
            &format!("app.{own}"),
            now,
            true
        ));
        for wrong in [
            "b.example.com".to_owned(),
            format!("c.{suffix}"),
            suffix.clone(),
        ] {
            let bad = leaf_for(&w, &chain, 1, &[&wrong], now);
            assert!(
                !validates(&w.roster, &chain, &bad, &wrong, now, true),
                "{wrong} must be refused"
            );
        }
    }
}

/// Gate 7 line 5, the keeper half: a keeper signs only for a key the roster
/// lists, and only that member's names.
#[test]
fn a_keeper_signs_only_for_listed_keys_and_their_names() {
    let now = testkit::T0;
    let w = mesh(3, 1, Mode::Automatic, now);
    let suffix = w.roster.authority.suffix.clone();
    let keeper = w.key_of(0);
    let stranger = testkit::id(&testkit::seeded(0x99));
    let refused = keeper_signs(
        &w.roster,
        &keeper,
        &w.renewal[&keeper],
        &stranger,
        &w.point(1),
        &[],
        now,
        &burned(&w.roster),
    )
    .unwrap_err();
    assert_eq!(refused, NOT_LISTED);
    for asked in [
        format!("c.{suffix}"),
        "b.example.com".into(),
        suffix.clone(),
    ] {
        let refused = w.keeper_signs(0, 1, &[asked], now).unwrap_err();
        assert!(refused.starts_with(NOT_ITS_NAME), "{refused}");
    }
    // Control: its own names are signed.
    w.keeper_signs(
        0,
        1,
        &[format!("b.{suffix}"), format!("api.b.{suffix}")],
        now,
    )
    .unwrap();
}

/// Gate 7 lines 3 and 4 with an injected clock: with the operator's
/// computer off (no approval at all), keepers renew every member's machine
/// authority past its lifetime: every six hours for 400 days each member
/// holds a usable chain, and every fifth day its certificate validates.
#[test]
fn keepers_renew_every_member_with_the_operator_off() {
    let t0 = testkit::T0;
    let w = mesh(4, 2, Mode::Automatic, t0);
    let suffix = w.roster.authority.suffix.clone();
    let mut held: Vec<Vec<Chain>> = (0..4).map(|i| vec![w.chain(i)]).collect();
    let mut renewed = 0;
    let mut now = t0;
    while now < t0 + 400 * DAY_MS {
        for (i, held) in held.iter_mut().enumerate() {
            let me = w.key_of(i);
            let current = best(&w.roster, &me, &w.point(i), held, now).map(|(c, _)| c.clone());
            if wants_renewal(&w.roster, current.as_ref(), now) {
                // A keeper renews itself; the others ask either keeper.
                let k = if i < 2 {
                    i
                } else {
                    (now / DAY_MS % 2) as usize
                };
                held.push(w.keeper_signs(k, i, &[], now).unwrap());
                renewed += 1;
            }
            let (chain, _) = best(&w.roster, &me, &w.point(i), held, now).unwrap_or_else(|| {
                panic!(
                    "member {i} has no usable chain at day {}",
                    (now - t0) / DAY_MS
                )
            });
            if (now - t0).is_multiple_of(5 * DAY_MS) {
                let host = format!("{}.{suffix}", name(i));
                let leaf = leaf_for(&w, chain, i, &[&host], now);
                assert!(validates(&w.roster, chain, &leaf, &host, now, true));
            }
        }
        now += 6 * 3600 * 1000;
    }
    // About one renewal per member every 45 days.
    assert!((30..=40).contains(&renewed), "{renewed} renewals");
}

/// Gate 7 line 6: in manual mode no keeper signs, machine authorities last
/// a year, and one approval after the threshold renews every member's.
#[test]
fn manual_mode_one_approval_after_the_threshold_renews_every_member() {
    let t0 = testkit::T0;
    let mut w = mesh(3, 1, Mode::Manual, t0);
    assert!(w.roster.members.iter().all(|m| m.renewal.is_none()));
    let keeper = w.key_of(0);
    assert!(
        keeper_signs(
            &w.roster,
            &keeper,
            &w.renewal[&keeper],
            &w.key_of(1),
            &w.point(1),
            &[],
            t0,
            &burned(&w.roster),
        )
        .is_err()
    );
    let first = pki::Info::read(&w.chain(1).authority).unwrap();
    assert_eq!(
        first.not_after_ms - first.not_before_ms,
        ms(MANUAL_MACHINE_AUTHORITY) + pki::BACKDATE_MS
    );
    // An approval before the threshold signs nothing again.
    assert!(w.approve(t0 + 100 * DAY_MS, |_| {}).is_empty());
    let after = t0 + 183 * DAY_MS;
    let changes = w.approve(after, |_| {});
    assert_eq!(changes.len(), 3, "{changes:?}");
    for i in 0..3 {
        let a = pki::Info::read(&w.chain(i).authority).unwrap();
        assert!(a.not_before_ms <= after && a.not_after_ms > after + 300 * DAY_MS);
        assert!(
            usable(
                &w.roster,
                &w.key_of(i),
                &w.point(i),
                &w.chain(i),
                t0 + 400 * DAY_MS
            )
            .is_some()
        );
    }
}

/// Gate 7 line 5, the removal half, and the in-crate part of lines 8 and
/// 9 (W3): a removed keeper's renewal authority and every removed machine's
/// authority are on the revocation list, members refuse chains through
/// them, and a restored machine is issued a new authority, over a new key a
/// keeper signs, while the revoked one stays refused.
#[test]
fn removal_revokes_and_a_restore_issues_a_new_authority() {
    let now = testkit::T0;
    let mut w = mesh(4, 2, Mode::Automatic, now);
    let suffix = w.roster.authority.suffix.clone();
    // Member c renewed through keeper b, then b and c are removed.
    let through_b = w.keeper_signs(1, 2, &[], now + DAY_MS).unwrap();
    let c_by_approval = w.chain(2);
    let (b, c) = (w.key_of(1), w.key_of(2));
    let b_renewal = w.roster.member(&b).unwrap().renewal.clone().unwrap();
    let b_machine = w.roster.member(&b).unwrap().web.clone().unwrap();
    w.approve_renewing(now + 2 * DAY_MS, &[0], |r| {
        r.members.retain(|m| m.key != b && m.key != c);
        r.removed = vec![b, c];
        r.removed.sort();
    });
    let listed = revoked(&w.roster);
    for der in [&b_renewal, &b_machine, &c_by_approval.authority] {
        assert!(listed.contains(&pki::Info::read(der).unwrap().serial));
    }
    let later = now + 3 * DAY_MS;
    let host = format!("c.{suffix}");
    for chain in [&through_b, &c_by_approval] {
        assert!(usable(&w.roster, &c, &w.point(2), chain, later).is_none());
    }
    // A device that never fetched the list still accepts c until expiry;
    // one that fetched it refuses c's chains, also those through b.
    let leaf = leaf_for(&w, &c_by_approval, 2, &[&host], later);
    assert!(validates(
        &w.roster,
        &c_by_approval,
        &leaf,
        &host,
        later,
        false
    ));
    assert!(!validates(
        &w.roster,
        &c_by_approval,
        &leaf,
        &host,
        later,
        true
    ));
    let leaf = leaf_for(&w, &through_b, 2, &[&host], later);
    assert!(!validates(&w.roster, &through_b, &leaf, &host, later, true));
    // A restore (a recovery roster built on these rules): c is listed again.
    // Browsers distrust its old authority by key, so its entry waits for
    // the new key c makes, and the revoked authority stays refused.
    let restored_at = now + 4 * DAY_MS;
    let mut back = member(c, "c", 0);
    back.web = Some(c_by_approval.authority.clone());
    // Members out of key order, as a recovery roster has them before it is
    // normalized: a bug once revoked the members a lookup then missed.
    let changes = w.approve(restored_at, |r| {
        r.removed.retain(|k| *k != c);
        r.members.push(back);
        r.members.reverse();
        r.restored = vec![c];
    });
    assert_eq!(revoked(&w.roster), listed, "a restore revokes nothing more");
    assert!(w.roster.member(&c).unwrap().web.is_none());
    assert!(
        changes
            .iter()
            .any(|v| v["web"] == "machine-authority-waiting" && v["name"] == "c"),
        "{changes:?}"
    );
    assert!(usable(&w.roster, &c, &w.point(2), &c_by_approval, restored_at).is_none());
    // Keeper a signs c's new key; the old key stays unserved.
    w.keys[2] = pki::generate_key().unwrap().to_vec();
    let new = w.keeper_signs(0, 2, &[], restored_at).unwrap();
    assert!(usable(&w.roster, &c, &w.point(2), &new, restored_at).is_some());
    let leaf = leaf_for(&w, &new, 2, &[&host], restored_at);
    assert!(validates(&w.roster, &new, &leaf, &host, restored_at, true));
}

/// Review H5: keeper a renewed c, and c is removed. The removal revokes
/// a's renewal authority and signs it again only over a's new renewal key,
/// so c's keeper-signed authority is refused through the new certificate:
/// webpki finds no issuer by name, and its signature does not verify under
/// the new key, which is what a builder that links by key identifier
/// (Schannel) or a distrust by key (Chromium) would need. A keeper that
/// offers its old key again gets no authority. A keeper signs only the key
/// the roster lists for a machine.
#[test]
fn a_removal_revokes_what_keepers_signed_and_signs_only_new_renewal_keys() {
    let now = testkit::T0;
    let mut w = mesh(4, 2, Mode::Automatic, now);
    let suffix = w.roster.authority.suffix.clone();
    let (a, b, c, d) = (w.key_of(0), w.key_of(1), w.key_of(2), w.key_of(3));
    let stranger = pki::point_of(&pki::generate_key().unwrap()).unwrap();
    let e = keeper_signs(
        &w.roster,
        &a,
        &w.renewal[&a],
        &c,
        &stranger,
        &[],
        now,
        &burned(&w.roster),
    )
    .unwrap_err();
    assert_eq!(e, NOT_ITS_KEY);
    let through_a = w.keeper_signs(0, 2, &[], now + DAY_MS).unwrap();
    let old_renewal = through_a.renewal.clone().unwrap();
    let b_old = w.roster.member(&b).unwrap().renewal.clone().unwrap();
    let host = format!("c.{suffix}");
    let leaf = leaf_for(&w, &through_a, 2, &[&host], now + DAY_MS);
    assert!(validates(
        &w.roster,
        &through_a,
        &leaf,
        &host,
        now + DAY_MS,
        true
    ));

    // Keeper a gives a new key; keeper b offers its old one again.
    let b_point = pki::Info::read(&b_old).unwrap().point.unwrap();
    let base = w.roster.clone();
    let mut renewal_keys = BTreeMap::new();
    let a_new = pki::generate_key().unwrap().to_vec();
    renewal_keys.insert(a, pki::point_of(&a_new).unwrap());
    renewal_keys.insert(b, b_point);
    w.roster.members.retain(|m| m.key != c);
    w.roster.removed = vec![c];
    let changes = at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &BTreeMap::new(),
            renewal_keys: &renewal_keys,
            guest_keys: &BTreeMap::new(),
            burned: &pki::Burned::default(),
            now_ms: now + 2 * DAY_MS,
        },
    )
    .unwrap();
    w.renewal.insert(a, a_new);
    let later = now + 3 * DAY_MS;
    let listed = revoked(&w.roster);
    for old in [&old_renewal, &b_old] {
        assert!(listed.contains(&pki::Info::read(old).unwrap().serial));
    }
    assert!(
        w.roster.member(&b).unwrap().renewal.is_none(),
        "{changes:?}"
    );
    assert!(
        changes
            .iter()
            .any(|v| v["web"] == "renewal-key-missing" && v["name"] == "b"),
        "{changes:?}"
    );
    let new_renewal = w.roster.member(&a).unwrap().renewal.clone().unwrap();
    let (old_i, new_i) = (
        pki::Info::read(&old_renewal).unwrap(),
        pki::Info::read(&new_renewal).unwrap(),
    );
    assert_ne!(new_i.point, old_i.point);
    let (_, child) = x509_parser::parse_x509_certificate(&through_a.authority).unwrap();
    let (_, new_cert) = x509_parser::parse_x509_certificate(&new_renewal).unwrap();
    assert!(child.verify_signature(Some(new_cert.public_key())).is_err());
    let relinked = Chain {
        authority: through_a.authority.clone(),
        renewal: Some(new_renewal),
    };
    for crl in [false, true] {
        assert!(!validates(&w.roster, &relinked, &leaf, &host, later, crl));
    }
    assert!(!validates(&w.roster, &through_a, &leaf, &host, later, true));
    let seen = [old_renewal.clone(), through_a.authority.clone()];
    assert!(distrusted(&w.roster, &seen).contains(&through_a.authority));
    // Under its new key, keeper a renews a listed member.
    let fresh = w.keeper_signs(0, 3, &[], later).unwrap();
    let d_host = format!("d.{suffix}");
    let d_leaf = leaf_for(&w, &fresh, 3, &[&d_host], later);
    assert!(validates(&w.roster, &fresh, &d_leaf, &d_host, later, true));
    assert!(usable(&w.roster, &d, &w.point(3), &fresh, later).is_some());
}

/// The H5 gate line's certificates, for real clients: written to the folder
/// `KOI_H5_LAB_OUT` names by the shipped approval and keeper signing, at
/// the real time, with throwaway keys. `scripts/lab/certmesh-h5.sh` and
/// curl.exe serve them. Keeper a renewed c, and b issues for the guests gw
/// and nas. Then one approval removes c and gw: keeper a gives a new
/// renewal key and b a new guest key. Each case is a chain and its leaf's
/// key:
///   old          c's leaf, c's keeper-signed authority, the old renewal authority
///   relink       the same, offered with the new renewal authority instead
///   relink-bare  the same, with no renewal authority at all
///   fresh        b's leaf under a keeper-signed authority after the removal
///   approval     b's leaf under the authority the removal's approval signed
///   guest-old    gw's leaf from the old guest authority, with it
///   guest-relink gw's leaf, offered with the new guest authority
///   guest-fresh  nas's leaf from the new guest authority
#[test]
#[ignore = "writes the H5 lab's certificates; run with KOI_H5_LAB_OUT"]
fn h5_lab_export() {
    let out = std::path::PathBuf::from(std::env::var("KOI_H5_LAB_OUT").unwrap());
    std::fs::create_dir_all(&out).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        - 60_000;
    let (mut w, gkeys) = with_guests(1, now);
    let suffix = w.roster.authority.suffix.clone();
    let (a, b, c) = (w.key_of(0), w.key_of(1), w.key_of(2));
    let through_a = w.keeper_signs(0, 2, &[], now).unwrap();
    let old_renewal = through_a.renewal.clone().unwrap();
    let old_guest = w.roster.member(&b).unwrap().guest.clone().unwrap();
    let guest_leaf = |authority: &[u8], key: &[u8], host: &str| {
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let der = pki::certificate_for_request(
            authority,
            key,
            &[host.to_owned()],
            &guest_request(&leaf_key, host),
            now,
            CERTIFICATE,
        )
        .unwrap();
        (der, leaf_key.serialize_der())
    };
    let gw = format!("gw.{suffix}");
    let gw_leaf = guest_leaf(&old_guest, &gkeys[&1], &gw);
    let new_renewal_key = pki::generate_key().unwrap().to_vec();
    let new_guest_key = pki::generate_key().unwrap().to_vec();
    let base = w.roster.clone();
    w.roster.members.retain(|m| m.key != c);
    w.roster.removed = vec![c];
    w.roster.guests.retain(|g| g.name != "gw");
    at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &BTreeMap::new(),
            renewal_keys: &BTreeMap::from([(a, pki::point_of(&new_renewal_key).unwrap())]),
            guest_keys: &BTreeMap::from([(b, pki::point_of(&new_guest_key).unwrap())]),
            burned: &pki::Burned::default(),
            now_ms: now,
        },
    )
    .unwrap();
    w.renewal.insert(a, new_renewal_key);
    let web = w.roster.authority.web.clone().unwrap();
    let new_renewal = w.roster.member(&a).unwrap().renewal.clone().unwrap();
    let new_guest = w.roster.member(&b).unwrap().guest.clone().unwrap();
    let fresh = w.keeper_signs(0, 1, &[], now).unwrap();
    let approval = w.chain(1);
    let write = |name: &str, text: String| std::fs::write(out.join(name), text).unwrap();
    write("root.pem", pki::pem("CERTIFICATE", &web.root));
    write("old-renewal.pem", pki::pem("CERTIFICATE", &old_renewal));
    write("old-guest.pem", pki::pem("CERTIFICATE", &old_guest));
    let crl = w.roster.revocations.clone().unwrap();
    std::fs::write(out.join("crl.der"), &crl).unwrap();
    write("crl.pem", pki::pem("X509 CRL", &crl));
    let mut list = String::new();
    let mut case = |case: &str, host: &str, leaf: &[u8], key: &[u8], above: Vec<&[u8]>| {
        let mut pem = pki::pem("CERTIFICATE", leaf);
        for der in above {
            pem += &pki::pem("CERTIFICATE", der);
        }
        write(&format!("{case}.chain.pem"), pem);
        write(&format!("{case}.key.pem"), pki::pem("PRIVATE KEY", key));
        list += &format!("{case} {host}\n");
    };
    let leaf = |chain: &Chain, i: usize| {
        let host = format!("{}.{suffix}", name(i));
        let (der, key) = pki::certificate(
            &chain.authority,
            &w.keys[i],
            std::slice::from_ref(&host),
            false,
            now,
            CERTIFICATE,
        )
        .unwrap();
        (host, der, key)
    };
    let (host, c_leaf, c_key) = leaf(&through_a, 2);
    let c_auth = through_a.authority.as_slice();
    case(
        "old",
        &host,
        &c_leaf,
        &c_key,
        vec![c_auth, &old_renewal, &web.authority],
    );
    case(
        "relink",
        &host,
        &c_leaf,
        &c_key,
        vec![c_auth, &new_renewal, &web.authority],
    );
    case("relink-bare", &host, &c_leaf, &c_key, vec![c_auth]);
    let (host, l, k) = leaf(&fresh, 1);
    case(
        "fresh",
        &host,
        &l,
        &k,
        vec![&fresh.authority, &new_renewal, &web.authority],
    );
    let (host, l, k) = leaf(&approval, 1);
    case(
        "approval",
        &host,
        &l,
        &k,
        vec![&approval.authority, &web.authority],
    );
    let (l, k) = &gw_leaf;
    case("guest-old", &gw, l, k, vec![&old_guest, &web.authority]);
    case("guest-relink", &gw, l, k, vec![&new_guest, &web.authority]);
    let nas = format!("nas.{suffix}");
    let (l, k) = guest_leaf(&new_guest, &new_guest_key, &nas);
    case(
        "guest-fresh",
        &nas,
        &l,
        &k,
        vec![&new_guest, &web.authority],
    );
    write("cases.txt", list);
}

/// Review H5, the one check: no authority is signed over a key a revoked
/// authority named, whatever its kind and whoever signs. Removing guest gw
/// narrows the guest issuer's authority, which revokes it: offered the old
/// guest key again, the approval leaves the issuer waiting instead of
/// signing a same-key twin, and given a new key it signs that one. Then
/// every signer refuses the old key with the plain message: the approval's
/// machine, renewal and guest authorities, and a keeper's, for the waiting
/// guest issuer and for a machine waiting for its key.
#[test]
fn no_authority_is_signed_over_a_key_a_revoked_authority_named() {
    let now = testkit::T0;
    let (mut w, gkeys) = with_guests(1, now);
    let (a, b, c) = (w.key_of(0), w.key_of(1), w.key_of(2));
    let suffix = w.roster.authority.suffix.clone();
    let old_guest = w.roster.member(&b).unwrap().guest.clone().unwrap();
    let old_point = pki::point_of(&gkeys[&1]).unwrap();
    let new_renewal_key = pki::generate_key().unwrap().to_vec();
    let base = w.roster.clone();
    w.roster.guests.retain(|g| g.name != "gw");
    let changes = at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &BTreeMap::new(),
            renewal_keys: &BTreeMap::from([(a, pki::point_of(&new_renewal_key).unwrap())]),
            guest_keys: &BTreeMap::from([(b, old_point)]),
            burned: &pki::Burned::default(),
            now_ms: now + DAY_MS,
        },
    )
    .unwrap();
    w.renewal.insert(a, new_renewal_key);
    assert!(w.roster.member(&b).unwrap().guest.is_none(), "{changes:?}");
    assert!(
        changes
            .iter()
            .any(|v| v["web"] == "guest-key-missing" && v["name"] == "b"),
        "{changes:?}"
    );
    assert!(revoked(&w.roster).contains(&pki::Info::read(&old_guest).unwrap().serial));

    // What a member's branch knows: the roster, and the old authority it saw.
    let mut known = burned(&w.roster);
    known.extend(pki::Burned::of(&revoked(&w.roster), [old_guest.as_slice()]));
    let web = w.roster.authority.web.clone().unwrap();
    let names = guests::guest_names(&w.roster);
    let at = now + 2 * DAY_MS;
    let refusals = [
        pki::machine_authority(
            &known,
            &web.authority,
            &w.suffix_key,
            &old_point,
            "c",
            &suffix,
            false,
            at,
            MACHINE_AUTHORITY,
        )
        .unwrap_err()
        .to_string(),
        pki::renewal_authority(
            &known,
            &web.authority,
            &w.suffix_key,
            &old_point,
            "a",
            &suffix,
            at,
            RENEWAL_AUTHORITY,
        )
        .unwrap_err()
        .to_string(),
        pki::guest_authority(
            &known,
            &web.authority,
            &w.suffix_key,
            &old_point,
            "b",
            &suffix,
            &names,
            at,
            MACHINE_AUTHORITY,
        )
        .unwrap_err()
        .to_string(),
        keeper_signs_guest(&w.roster, &a, &w.renewal[&a], &b, &old_point, at, &known).unwrap_err(),
        {
            let mut waiting = w.roster.clone();
            for m in &mut waiting.members {
                if m.key == c {
                    m.web = None;
                }
            }
            keeper_signs(
                &waiting,
                &a,
                &w.renewal[&a],
                &c,
                &old_point,
                &[],
                at,
                &known,
            )
            .unwrap_err()
        },
    ];
    for e in refusals {
        assert_eq!(e, pki::BURNED);
    }
    // Given a new key, the next approval signs the narrower authority over it.
    let new_point = pki::point_of(&pki::generate_key().unwrap()).unwrap();
    let base = w.roster.clone();
    at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &BTreeMap::new(),
            renewal_keys: &BTreeMap::new(),
            guest_keys: &BTreeMap::from([(b, new_point)]),
            burned: &known,
            now_ms: at,
        },
    )
    .unwrap();
    let new_guest = w.roster.member(&b).unwrap().guest.clone().unwrap();
    assert_eq!(pki::Info::read(&new_guest).unwrap().point, Some(new_point));
    // Distrust (found on Windows at the wrap-up): the revoked guest
    // authority is refused; the guest issuer's listed one, which names no
    // member, is not.
    let refused = distrusted(&w.roster, &[old_guest.clone(), new_guest.clone()]);
    assert!(refused.contains(&old_guest));
    assert!(
        !refused.contains(&new_guest),
        "the listed guest authority is distrusted"
    );
}

/// Gate 7 line 9 in manual mode, with an injected clock: a restored
/// machine's branch sees its old authority revoked and makes a new web key
/// by itself, says it waits for the next approval, and that approval, which
/// asks the machine for its key, signs the new key and never the old one.
/// The old authority stays revoked.
#[test]
fn manual_mode_a_restored_machine_waits_then_the_next_approval_signs_its_new_key() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    };
    let t0 = testkit::T0;
    let mut w = mesh(3, 0, Mode::Manual, t0);
    let now = Arc::new(AtomicU64::new(t0));
    let clock: crate::links::Clock = {
        let now = now.clone();
        Arc::new(move || now.load(SeqCst))
    };
    let dir = tempfile::tempdir().unwrap();
    let branch = branch::Branch::open(dir.path().join("web"), None, clock).unwrap();
    let (a, c) = (w.key_of(0), w.key_of(2));
    let sign = |w: &mut Web, at: u64, keys: BTreeMap<KeyId, Point>| {
        let base = w.roster.clone();
        at_approval(
            &base,
            &mut w.roster,
            &ApprovalWeb {
                suffix_key: &w.suffix_key,
                web_keys: &keys,
                renewal_keys: &BTreeMap::new(),
                guest_keys: &BTreeMap::new(),
                burned: &pki::Burned::default(),
                now_ms: at,
            },
        )
        .unwrap()
    };
    // c's entry names this branch's key.
    w.roster
        .members
        .iter_mut()
        .find(|m| m.key == c)
        .unwrap()
        .web = None;
    sign(&mut w, t0, [(c, branch.point())].into_iter().collect());
    let step = |b: &branch::Branch, r: &Roster| b.step(r, &c, &[], &BTreeMap::new(), &[]);
    step(&branch, &w.roster);
    assert_eq!(branch.status().chain.as_deref(), Some("approval"));
    let old_point = branch.point();
    let old = w.roster.member(&c).unwrap().web.clone().unwrap();
    // Removed, then restored.
    w.approve(t0 + DAY_MS, |r| {
        r.members.retain(|m| m.key != c);
        r.removed = vec![c];
    });
    now.store(t0 + DAY_MS, SeqCst);
    step(&branch, &w.roster);
    let listed = revoked(&w.roster);
    let mut back = member(c, "c", 0);
    back.web = Some(old.clone());
    // The restore is given c's old key, as a recovery that asked c before
    // it saw the revocation would be: it signs nothing over it.
    let base = w.roster.clone();
    w.roster.removed.clear();
    w.roster.members.push(back);
    w.roster.restored = vec![c];
    at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &[(c, old_point)].into_iter().collect(),
            renewal_keys: &BTreeMap::new(),
            guest_keys: &BTreeMap::new(),
            burned: &pki::Burned::default(),
            now_ms: t0 + 2 * DAY_MS,
        },
    )
    .unwrap();
    assert!(w.roster.member(&c).unwrap().web.is_none());
    now.store(t0 + 2 * DAY_MS, SeqCst);
    step(&branch, &w.roster);
    assert_ne!(branch.point(), old_point, "the machine made a new web key");
    let status = branch.status();
    assert!(status.chain.is_none());
    assert!(
        status
            .waiting
            .as_deref()
            .is_some_and(|t| t.contains("next approval")),
        "{status:?}"
    );
    assert!(
        status
            .note
            .as_deref()
            .is_some_and(|t| t.contains("fails closed")),
        "{status:?}"
    );
    assert!(branch.watch_identity().borrow().material.is_none());
    w.roster.restored.clear();
    // The next approval asks c for its key, as over its link, and signs it.
    let answer = branch
        .answer(&w.roster, &c, &a, &serde_json::json!({"op": "web-key"}))
        .unwrap();
    let asked: Point = (0..crate::document::POINT)
        .map(|i| {
            u8::from_str_radix(&answer["key"].as_str().unwrap()[2 * i..2 * i + 2], 16).unwrap()
        })
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();
    assert_eq!(asked, branch.point());
    sign(&mut w, t0 + 4 * DAY_MS, [(c, asked)].into_iter().collect());
    now.store(t0 + 4 * DAY_MS, SeqCst);
    step(&branch, &w.roster);
    let status = branch.status();
    assert_eq!(status.chain.as_deref(), Some("approval"));
    assert!(status.waiting.is_none());
    // Seen on Windows, 2026-12-18: "fails closed" outlived its cause.
    assert!(status.note.is_none(), "{status:?}");
    assert!(branch.watch_identity().borrow().material.is_some());
    assert_eq!(
        revoked(&w.roster),
        listed,
        "the old authority stays revoked"
    );
    let old = Chain {
        authority: old,
        renewal: None,
    };
    assert!(usable(&w.roster, &c, &branch.point(), &old, t0 + 4 * DAY_MS).is_none());
}

/// W4 and Gate 7 line 10 with an injected clock: nobody approves anything
/// and no keeper renews; the warning comes at its lead time, and at the
/// deadline no chain is usable, so nothing is served (HTTPS fails closed).
#[test]
fn w4_the_web_deadline_warns_then_fails_closed() {
    let t0 = testkit::T0;
    let w = mesh(2, 0, Mode::Automatic, t0);
    let (me, point, chain) = (w.key_of(1), w.point(1), w.chain(1));
    let end = usable(&w.roster, &me, &point, &chain, t0).unwrap();
    assert_eq!(end, t0 + ms(MANUAL_MACHINE_AUTHORITY), "no keeper: a year");
    let lead = end - ms(DEADLINE_WARNING);
    assert_eq!(deadline(Some(end), lead - 1), Deadline::Clear);
    assert_eq!(deadline(Some(end), lead), Deadline::Warning);
    assert_eq!(deadline(Some(end), end - 1), Deadline::Warning);
    assert!(usable(&w.roster, &me, &point, &chain, end).is_none());
    let picked = best(&w.roster, &me, &point, std::slice::from_ref(&chain), end).map(|(_, e)| e);
    assert_eq!(deadline(picked, end), Deadline::Passed);
}

/// Gate 7 line 11 and L2's web part, in-crate: replacing the web root with
/// the words gives a new root and a suffix authority over the next
/// generation's key, every member's authority is signed again under it,
/// and the old chain does not validate against the new root.
#[test]
fn replacing_the_web_root_re_signs_every_member_under_a_new_key() {
    let t0 = testkit::T0;
    let w = mesh(3, 1, Mode::Automatic, t0);
    let words = test_words();
    assert_eq!(generation_of(&w.roster, &words), Some(0));
    let mut next = w.roster.clone();
    let new_key = replace_root(&mut next, &words, t0 + DAY_MS).unwrap();
    assert_eq!(generation_of(&next, &words), Some(1));
    assert_ne!(new_key.to_vec(), w.suffix_key);
    let old_root = &w.roster.authority.web.as_ref().unwrap().root;
    assert_ne!(old_root, &next.authority.web.as_ref().unwrap().root);
    let suffix = next.authority.suffix.clone();
    for i in 0..3 {
        let chain = Chain {
            authority: next.member(&w.key_of(i)).unwrap().web.clone().unwrap(),
            renewal: None,
        };
        let host = format!("{}.{suffix}", name(i));
        let leaf = leaf_for(&w, &chain, i, &[&host], t0 + DAY_MS);
        assert!(validates(&next, &chain, &leaf, &host, t0 + DAY_MS, true));
        let old = w.chain(i);
        let leaf = leaf_for(&w, &old, i, &[&host], t0 + DAY_MS);
        assert!(!validates(&next, &old, &leaf, &host, t0 + DAY_MS, false));
    }
    // A keeper's renewal key is not carried to the new root (review H5).
    assert!(next.member(&w.key_of(0)).unwrap().renewal.is_none());
    // Words that are not the mesh's replace nothing.
    let other = Secret::from_entropy([0x11; 32]);
    assert!(replace_root(&mut w.roster.clone(), &other, t0).is_err());
}

/// Found at the wrap-up (L2 in the web lab): a new web root signs the
/// renewal keys keepers gave and the web key a waiting member gave, which
/// goes before the key its entry names. Without them a machine restored
/// before the replacement was served by no one until the next approval.
#[test]
fn a_new_web_root_signs_the_keys_keepers_and_waiting_members_gave() {
    let t0 = testkit::T0;
    let w = mesh(3, 1, Mode::Automatic, t0);
    let words = test_words();
    let (keeper, waiting) = (w.key_of(0), w.key_of(2));
    let renewal = pki::point_of(&pki::generate_key().unwrap()).unwrap();
    let new_web = pki::point_of(&pki::generate_key().unwrap()).unwrap();
    let mut next = w.roster.clone();
    let suffix_key = suffix_key(&next, &words, true).unwrap();
    replace_root_with(
        &mut next,
        &suffix_key,
        &BTreeMap::from([(waiting, new_web)]),
        &BTreeMap::from([(keeper, renewal)]),
        t0 + DAY_MS,
    )
    .unwrap();
    let read = |d: &Option<Vec<u8>>| pki::Info::read(d.as_deref().unwrap()).unwrap().point;
    assert_eq!(read(&next.member(&keeper).unwrap().renewal), Some(renewal));
    assert_eq!(read(&next.member(&waiting).unwrap().web), Some(new_web));
    assert_eq!(
        read(&next.member(&w.key_of(1)).unwrap().web),
        Some(w.point(1))
    );
}

/// A member's branch in the daemon, with an injected clock: it serves from
/// the approval's chain, issues itself a new certificate before the old one
/// runs out, asks a keeper past the threshold (at most once a minute),
/// refuses an answer that does not serve it, keeps the keeper's chain across
/// a restart, and serves nothing once the deadline passes.
#[test]
fn a_members_branch_renews_through_a_keeper_and_fails_closed() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    };
    let t0 = testkit::T0;
    let w = mesh(3, 1, Mode::Automatic, t0);
    let now = Arc::new(AtomicU64::new(t0));
    let clock = || -> crate::links::Clock {
        let now = now.clone();
        Arc::new(move || now.load(SeqCst))
    };
    let dir = tempfile::tempdir().unwrap();
    let branch = branch::Branch::open(dir.path().join("web"), None, clock()).unwrap();
    // The member's request named this branch's key; the approval signed it.
    let mut r = w.roster.clone();
    let me = w.key_of(1);
    let base = r.clone();
    r.members.iter_mut().find(|m| m.key == me).unwrap().web = None;
    at_approval(
        &base,
        &mut r,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &[(me, branch.point())].into_iter().collect(),
            renewal_keys: &BTreeMap::new(),
            guest_keys: &BTreeMap::new(),
            burned: &pki::Burned::default(),
            now_ms: t0,
        },
    )
    .unwrap();
    let keeper = w.key_of(0);
    let step = |b: &branch::Branch| b.step(&r, &me, &[], &BTreeMap::new(), &[keeper]);
    assert_eq!(step(&branch), None);
    assert_eq!(branch.status().chain.as_deref(), Some("approval"));
    let identity = branch.watch_identity();
    let first = identity.borrow().material.clone().unwrap();
    now.store(t0 + 6 * DAY_MS, SeqCst);
    step(&branch);
    assert_ne!(identity.borrow().material.clone().unwrap(), first);
    let at = t0 + 46 * DAY_MS;
    now.store(at, SeqCst);
    assert_eq!(step(&branch), Some(keeper));
    assert_eq!(step(&branch), None, "at most once a minute");
    let answer = |authority: &[u8]| {
        serde_json::json!({
            "authority": STANDARD.encode(authority),
            "renewal": STANDARD.encode(r.member(&keeper).unwrap().renewal.as_ref().unwrap()),
        })
    };
    // Signed for another member's key: refused.
    let wrong = w.keeper_signs(0, 2, &[], at).unwrap();
    assert!(
        branch
            .take_renewed(&r, &me, &answer(&wrong.authority))
            .is_err()
    );
    let signed = keeper_signs(
        &r,
        &keeper,
        &w.renewal[&keeper],
        &me,
        &branch.point(),
        &[],
        at,
        &burned(&w.roster),
    )
    .unwrap();
    branch.take_renewed(&r, &me, &answer(&signed)).unwrap();
    step(&branch);
    assert_eq!(branch.status().chain.as_deref(), Some("keeper"));
    drop(branch);
    let branch = branch::Branch::open(dir.path().join("web"), None, clock()).unwrap();
    step(&branch);
    assert_eq!(branch.status().chain.as_deref(), Some("keeper"));
    now.store(at + 400 * DAY_MS, SeqCst);
    step(&branch);
    assert_eq!(branch.status().deadline, "passed");
    assert!(branch.watch_identity().borrow().material.is_none());
}

/// Review H4: a member that floods its keeper with renewals gets a few an
/// hour, while another member is still served, and its share returns when
/// the hour has passed. Asks the keeper refuses use none of the share.
#[test]
fn a_keeper_renews_one_member_only_a_few_times_an_hour() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    };
    let t0 = testkit::T0;
    let mut w = mesh(3, 1, Mode::Automatic, t0);
    let keeper = w.key_of(0);
    let now = Arc::new(AtomicU64::new(t0));
    let clock: crate::links::Clock = {
        let now = now.clone();
        Arc::new(move || now.load(SeqCst))
    };
    let scratch = tempfile::tempdir().unwrap();
    let branch = branch::Branch::open(scratch.path().join("web"), None, clock).unwrap();
    // The keeper's renewal key as an approval gets it: the next key, given
    // again on a second ask, signed, then switched to when the keeper
    // adopts the roster.
    let next = branch.next_renewal_point().unwrap();
    assert_eq!(branch.next_renewal_point().unwrap(), next);
    let base = w.roster.clone();
    at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &BTreeMap::new(),
            renewal_keys: &BTreeMap::from([(keeper, next)]),
            guest_keys: &BTreeMap::new(),
            burned: &pki::Burned::default(),
            now_ms: t0,
        },
    )
    .unwrap();
    branch.step(&w.roster, &keeper, &[], &BTreeMap::new(), &[keeper]);
    assert!(branch.status().renews);
    assert_ne!(branch.next_renewal_point().unwrap(), next);
    let renew = |i: usize| {
        let call = serde_json::json!({"op": "web-renew", "key": crate::document::hex(&w.point(i))});
        branch.answer(&w.roster, &keeper, &w.key_of(i), &call)
    };
    // Found at the wrap-up: a member asking while its keeper could not sign
    // yet was then refused for an hour. A refused ask signs nothing and
    // takes nothing from the share.
    let suffix = w.roster.authority.suffix.clone();
    let not_its_name = serde_json::json!({"op": "web-renew",
        "key": crate::document::hex(&w.point(1)), "names": [format!("c.{suffix}")]});
    for _ in 0..5 {
        let e = branch
            .answer(&w.roster, &keeper, &w.key_of(1), &not_its_name)
            .unwrap_err();
        assert!(!e.contains("too often"), "{e}");
    }
    for _ in 0..4 {
        renew(1).unwrap();
    }
    let e = renew(1).unwrap_err();
    assert!(e.contains("too often"), "{e}");
    renew(2).unwrap();
    now.store(t0 + 3600 * 1000, SeqCst);
    renew(1).unwrap();
}

/// Found at the wrap-up: the approval that makes b a keeper asks b for
/// its renewal key while b's roster does not list it as a keeper yet, and
/// b answers with the key that approval signs.
#[test]
fn a_member_gives_its_renewal_key_before_it_is_a_keeper() {
    let t0 = testkit::T0;
    let w = mesh(3, 1, Mode::Automatic, t0);
    let (a, b) = (w.key_of(0), w.key_of(1));
    assert!(!w.roster.member(&b).unwrap().duties.has(Duties::KEEPER));
    let scratch = tempfile::tempdir().unwrap();
    let clock: crate::links::Clock = std::sync::Arc::new(move || t0);
    let branch = branch::Branch::open(scratch.path().join("web"), None, clock).unwrap();
    let call = serde_json::json!({"op": "web-renewal-key"});
    let answer = branch.answer(&w.roster, &b, &a, &call).unwrap();
    let next = branch.next_renewal_point().unwrap();
    assert_eq!(answer["key"], crate::document::hex(&next));
}

/// Review M5: after b's removal, c distrusts b's authority. Members then
/// serve c more authorities than it remembers, which pushes b's out of
/// what c has seen. b's authority stays distrusted, and it is still
/// distrusted after a restart that lost what c had seen.
#[test]
fn a_flood_of_authorities_never_takes_one_out_of_distrust() {
    let now = testkit::T0;
    let mut w = mesh(3, 1, Mode::Automatic, now);
    let (b, c) = (w.key_of(1), w.key_of(2));
    let removed = w.chain(1).authority;
    let later = now + DAY_MS;
    let scratch = tempfile::tempdir().unwrap();
    let (dir, stage) = (scratch.path().join("web"), scratch.path().join("stage"));
    let clock: crate::links::Clock = std::sync::Arc::new(move || later);
    let branch = branch::Branch::open(dir.clone(), Some(stage.clone()), clock.clone()).unwrap();
    let none = BTreeMap::new();
    branch.step(&w.roster, &c, &[], &none, &[]);
    w.approve(later, |r| {
        r.members.retain(|m| m.key != b);
        r.removed = vec![b];
    });
    branch.step(&w.roster, &c, &[], &none, &[]);
    assert!(branch.watch_distrusted().borrow().contains(&removed));

    // Longer names than b's sort after it, so trimming takes b's first.
    let web = w.roster.authority.web.clone().unwrap();
    let suffix = w.roster.authority.suffix.clone();
    let point = w.point(2);
    for i in 0..MAX_SEEN + 8 {
        let der = pki::machine_authority(
            &pki::Burned::default(),
            &web.authority,
            &w.suffix_key,
            &point,
            &format!("flood-{i:06}"),
            &suffix,
            false,
            now,
            MACHINE_AUTHORITY,
        )
        .unwrap();
        branch.take_chain(
            &w.roster,
            &serde_json::json!({"authority": STANDARD.encode(der)}),
        );
    }
    branch.step(&w.roster, &c, &[], &none, &[]);
    let staged: Value = serde_json::from_slice(&std::fs::read(&stage).unwrap()).unwrap();
    let seen = staged["seen"].as_array().unwrap();
    assert_eq!(seen.len(), MAX_SEEN);
    assert!(!seen.contains(&Value::from(STANDARD.encode(&removed))));
    assert!(branch.watch_distrusted().borrow().contains(&removed));

    drop(branch);
    std::fs::remove_file(dir.join("seen.json")).unwrap();
    let branch = branch::Branch::open(dir, Some(stage), clock).unwrap();
    branch.step(&w.roster, &c, &[], &none, &[]);
    assert!(branch.watch_distrusted().borrow().contains(&removed));
}

// ---------------------------------------------------------------- Phase 8

/// A mesh of three (a keeper, b, c) whose member `issuer` holds the
/// guest-issuer duty, with the ACME guests `gw` and `nas`, the duty's
/// guest key made here and signed at one approval. Returns the guest keys
/// by member index.
fn with_guests(issuer: usize, now: u64) -> (Web, BTreeMap<usize, Vec<u8>>) {
    let mut w = mesh(3, 1, Mode::Automatic, now);
    let gkeys: BTreeMap<usize, Vec<u8>> = (0..3)
        .map(|i| (i, pki::generate_key().unwrap().to_vec()))
        .collect();
    let holder = w.key_of(issuer);
    let base = w.roster.clone();
    for m in &mut w.roster.members {
        if m.key == holder {
            m.duties = Duties(m.duties.0 | Duties::GUEST_ISSUER);
        }
    }
    for (name, last) in [("gw", 1u8), ("nas", 2)] {
        w.roster.guests.push(crate::document::Guest {
            name: name.into(),
            address: std::net::IpAddr::from([192, 168, 1, last]),
            route: crate::document::GuestRoute::Acme,
            account: None,
        });
    }
    w.roster.normalize();
    let point = pki::point_of(&gkeys[&issuer]).unwrap();
    at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &BTreeMap::new(),
            renewal_keys: &BTreeMap::new(),
            guest_keys: &[(holder, point)].into_iter().collect(),
            burned: &pki::Burned::default(),
            now_ms: now,
        },
    )
    .unwrap();
    (w, gkeys)
}

/// The guest issuer's chain as its roster entry carries it.
fn guest_chain(w: &Web, i: usize) -> Chain {
    Chain {
        authority: w
            .roster
            .member(&w.key_of(i))
            .unwrap()
            .guest
            .clone()
            .unwrap(),
        renewal: None,
    }
}

/// A guest's own signing request for `host`, over a key it keeps.
fn guest_request(key: &rcgen::KeyPair, host: &str) -> Vec<u8> {
    rcgen::CertificateParams::new(vec![host.to_owned()])
        .unwrap()
        .serialize_request(key)
        .unwrap()
        .der()
        .to_vec()
}

/// The issuer signs a guest's request from `chain` with its guest key.
fn guest_leaf(chain: &Chain, gkey: &[u8], host: &str, request: &[u8], now: u64) -> Vec<u8> {
    pki::certificate_for_request(
        &chain.authority,
        gkey,
        &[host.to_owned()],
        request,
        now,
        guests::POLICY.certificate,
    )
    .unwrap()
}

/// W6 and Gate 8 line 4, in process: the binding is released only to a
/// request an operator key the roster names signed, for an ACME guest it
/// lists, near the issuer's clock, and once per request. It admits one
/// account, refuses a wrong key, a second use and a late use alike, and the
/// account it admits obtains its own guest's name and no other.
#[test]
fn w6_a_binding_works_once_expires_and_obtains_no_other_name() {
    let now = testkit::T0;
    let (w, _) = with_guests(2, now);
    let suffix = w.roster.authority.suffix.clone();
    let issuer = w.key_of(2);
    let m = Mesh::new();
    let operator = &m.operators[0];
    let call = guests::binding_request(operator, &issuer, "gw", now).unwrap();
    let mut desk = guests::Desk::default();

    // Refused requests: a key the roster does not name, a guest it does
    // not list, a time far from the issuer's, an issuer without the duty.
    let stranger = testkit::seeded(0x77);
    for (bad, why) in [
        (
            guests::binding_request(&stranger, &issuer, "gw", now).unwrap(),
            "no key this roster names",
        ),
        (
            guests::binding_request(operator, &issuer, "printer", now).unwrap(),
            "lists no guest",
        ),
        (
            guests::binding_request(operator, &issuer, "gw", now - 10 * 60_000).unwrap(),
            "time",
        ),
    ] {
        let e = guests::check_binding_request(&w.roster, &issuer, &bad, now).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    let e = guests::check_binding_request(&w.roster, &w.key_of(1), &call, now).unwrap_err();
    assert!(e.contains("does not hold"), "{e}");

    // Released once: the same request is refused the second time.
    let (name, hash) = guests::check_binding_request(&w.roster, &issuer, &call, now).unwrap();
    let released = desk.release(&name, hash, now).unwrap();
    assert!(desk.release(&name, hash, now + 1).is_err());

    let account = pki::point_of(&pki::generate_key().unwrap()).unwrap();
    let other = pki::point_of(&pki::generate_key().unwrap()).unwrap();
    let right = |k: &[u8]| k == released.mac.as_slice();
    let wrong = |_: &[u8]| false;
    assert_eq!(
        desk.redeem(&released.kid, account, &wrong, now),
        Err(guests::BINDING_REFUSED)
    );
    assert_eq!(
        desk.redeem(&released.kid, account, &right, now).as_deref(),
        Ok("gw")
    );
    // Used twice.
    assert_eq!(
        desk.redeem(&released.kid, other, &right, now),
        Err(guests::BINDING_REFUSED)
    );
    // Late: a new binding, redeemed after its time.
    let late_call = guests::binding_request(operator, &issuer, "nas", now).unwrap();
    let (n2, h2) = guests::check_binding_request(&w.roster, &issuer, &late_call, now).unwrap();
    let late = desk.release(&n2, h2, now).unwrap();
    let after = now + guests::BINDING.as_millis() as u64;
    assert_eq!(
        desk.redeem(
            &late.kid,
            other,
            &|k: &[u8]| k == late.mac.as_slice(),
            after
        ),
        Err(guests::BINDING_REFUSED)
    );
    // Another name: the account bound for gw obtains gw only.
    let id = guests::thumbprint(&account);
    let gw = format!("gw.{suffix}");
    assert_eq!(
        guests::authorize(&desk, &w.roster, &id, std::slice::from_ref(&gw)),
        Ok(vec![gw.clone()])
    );
    for asked in [
        format!("nas.{suffix}"),
        format!("b.{suffix}"),
        format!("acme.{suffix}"),
        "gw.example.com".to_owned(),
    ] {
        assert!(
            guests::authorize(&desk, &w.roster, &id, &[gw.clone(), asked.clone()]).is_err(),
            "{asked} must be refused"
        );
    }
    // An account no binding admitted obtains nothing.
    assert!(guests::authorize(&desk, &w.roster, &guests::thumbprint(&other), &[gw]).is_err());
}

/// W7: after the guest issuer is removed, members stop answering the role
/// name, and its guest authority is on the revocation list. A device
/// without Koi that does not fetch the list still accepts a certificate the
/// removed issuer signs, until the authority expires (the limit this case
/// records); one that fetched the list refuses it. The guest authority
/// never names a member.
#[test]
fn w7_a_removed_guest_issuer_is_revoked_and_its_role_name_goes() {
    let now = testkit::T0;
    let (mut w, gkeys) = with_guests(2, now);
    let suffix = w.roster.authority.suffix.clone();
    let chain = guest_chain(&w, 2);
    let gw = format!("gw.{suffix}");
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = guest_leaf(&chain, &gkeys[&2], &gw, &guest_request(&key, &gw), now);
    assert!(validates(&w.roster, &chain, &leaf, &gw, now, true));
    // The guest authority cannot name a member.
    let b = format!("b.{suffix}");
    let stolen = guest_leaf(&chain, &gkeys[&2], &b, &guest_request(&key, &b), now);
    assert!(!validates(&w.roster, &chain, &stolen, &b, now, false));

    let c = w.key_of(2);
    let verified: BTreeMap<KeyId, Vec<std::net::IpAddr>> = (0..3)
        .map(|i| {
            (
                w.key_of(i),
                vec![std::net::IpAddr::from([10, 0, 0, i as u8 + 1])],
            )
        })
        .collect();
    let role = format!("acme.{suffix}");
    let answers = |r: &Roster, v: &BTreeMap<KeyId, Vec<std::net::IpAddr>>| -> Vec<String> {
        mesh_names(r, v).into_iter().map(|(n, _)| n).collect()
    };
    assert!(answers(&w.roster, &verified).contains(&role));
    assert!(answers(&w.roster, &verified).contains(&gw));

    let serial = pki::Info::read(&chain.authority).unwrap().serial;
    w.approve(now + 1000, |r| {
        r.members.retain(|m| m.key != c);
        r.removed.push(c);
    });
    let later = now + 2000;
    assert!(revoked(&w.roster).contains(&serial), "the list names it");
    let mut still: BTreeMap<KeyId, Vec<std::net::IpAddr>> = verified.clone();
    still.remove(&c);
    assert!(!answers(&w.roster, &still).contains(&role), "no role name");
    assert!(
        answers(&w.roster, &still).contains(&gw),
        "the guest keeps its name"
    );
    // A device without Koi: accepts until it fetches the list.
    assert!(validates(&w.roster, &chain, &leaf, &gw, later, false));
    assert!(!validates(&w.roster, &chain, &leaf, &gw, later, true));
}

/// L3 and Gate 8 lines 2 and 3, in process with an injected clock: the
/// guest renews by itself every 20 days; after the issuing duty moves to
/// another member in one approval, its next renewal succeeds there with
/// the same account and the same role name, nothing changed on the guest;
/// and with the operator's computer off for 300 days a keeper renews the
/// new holder's guest authority, so every renewal keeps validating.
#[test]
fn l3_the_issuing_duty_moves_and_the_guest_renews_unchanged() {
    let t0 = testkit::T0;
    let (mut w, gkeys) = with_guests(2, t0);
    let suffix = w.roster.authority.suffix.clone();
    let gw = format!("gw.{suffix}");
    // The guest's account, bound on c and recorded by an approval.
    let account = pki::point_of(&pki::generate_key().unwrap()).unwrap();
    w.approve(t0 + 1, |r| {
        r.guests
            .iter_mut()
            .find(|g| g.name == "gw")
            .unwrap()
            .account = Some(account);
    });
    let id = guests::thumbprint(&account);
    let tls_key = rcgen::KeyPair::generate().unwrap();
    let request = guest_request(&tls_key, &gw);

    // Day 0 and day 20 on c.
    let desk_c = guests::Desk::default();
    let mut held: BTreeMap<usize, Vec<Chain>> = BTreeMap::new();
    held.insert(2, vec![guest_chain(&w, 2)]);
    for day in [0u64, 20] {
        let now = t0 + day * DAY_MS;
        assert_eq!(
            guests::authorize(&desk_c, &w.roster, &id, std::slice::from_ref(&gw)),
            Ok(vec![gw.clone()])
        );
        let chain = held[&2][0].clone();
        let leaf = guest_leaf(&chain, &gkeys[&2], &gw, &request, now);
        assert!(
            validates(&w.roster, &chain, &leaf, &gw, now, true),
            "day {day} on c"
        );
    }

    // Day 25: one approval moves the duty from c to b, over b's guest key.
    let moved = t0 + 25 * DAY_MS;
    let (b, c) = (w.key_of(1), w.key_of(2));
    let old_serial = pki::Info::read(&held[&2][0].authority).unwrap().serial;
    let base = w.roster.clone();
    for m in &mut w.roster.members {
        if m.key == c {
            m.duties = Duties(m.duties.0 & !Duties::GUEST_ISSUER);
        }
        if m.key == b {
            m.duties = Duties(m.duties.0 | Duties::GUEST_ISSUER);
        }
    }
    let changes = at_approval(
        &base,
        &mut w.roster,
        &ApprovalWeb {
            suffix_key: &w.suffix_key,
            web_keys: &BTreeMap::new(),
            renewal_keys: &BTreeMap::new(),
            guest_keys: &[(b, pki::point_of(&gkeys[&1]).unwrap())]
                .into_iter()
                .collect(),
            burned: &pki::Burned::default(),
            now_ms: moved,
        },
    )
    .unwrap();
    assert!(
        changes
            .iter()
            .any(|c| c["web"] == "guest-authority-withdrawn")
    );
    assert!(
        revoked(&w.roster).contains(&old_serial),
        "c's authority is revoked"
    );
    held.insert(1, vec![guest_chain(&w, 1)]);
    assert!(
        guest_usable(
            &w.roster,
            &c,
            &pki::point_of(&gkeys[&2]).unwrap(),
            &held[&2][0],
            moved
        )
        .is_none()
    );

    // From then on b serves the same account and role name. A fresh desk:
    // b knows the account from the roster alone. Keeper a renews b's guest
    // authority with the operator's computer off.
    let desk_b = guests::Desk::default();
    let point_b = pki::point_of(&gkeys[&1]).unwrap();
    let keeper = w.key_of(0);
    let mut renewals = 0;
    let mut day = 40;
    while day <= 325 {
        let now = t0 + day * DAY_MS;
        let current = held[&1]
            .iter()
            .filter_map(|ch| {
                guest_usable(&w.roster, &b, &point_b, ch, now).map(|e| (ch.clone(), e))
            })
            .max_by_key(|(_, e)| *e)
            .map(|(ch, _)| ch);
        if wants_guest_renewal(&w.roster, current.as_ref(), now) {
            let der = keeper_signs_guest(
                &w.roster,
                &keeper,
                &w.renewal[&keeper],
                &b,
                &point_b,
                now,
                &burned(&w.roster),
            )
            .unwrap();
            held.get_mut(&1).unwrap().push(Chain {
                authority: der,
                renewal: w.roster.member(&keeper).unwrap().renewal.clone(),
            });
            renewals += 1;
        }
        let chain = held[&1]
            .iter()
            .filter_map(|ch| {
                guest_usable(&w.roster, &b, &point_b, ch, now).map(|e| (ch.clone(), e))
            })
            .max_by_key(|(_, e)| *e)
            .map(|(ch, _)| ch)
            .unwrap_or_else(|| panic!("b has no usable guest chain at day {day}"));
        assert_eq!(
            guests::authorize(&desk_b, &w.roster, &id, std::slice::from_ref(&gw)),
            Ok(vec![gw.clone()])
        );
        let leaf = guest_leaf(&chain, &gkeys[&1], &gw, &request, now);
        assert!(
            validates(&w.roster, &chain, &leaf, &gw, now, true),
            "day {day} on b"
        );
        day += 20;
    }
    assert!(
        renewals >= 3,
        "a keeper renewed b's guest authority {renewals} times"
    );
    // A keeper refuses to sign a guest authority for a member without the duty.
    assert!(
        keeper_signs_guest(
            &w.roster,
            &keeper,
            &w.renewal[&keeper],
            &c,
            &point_b,
            t0 + 40 * DAY_MS,
            &burned(&w.roster),
        )
        .is_err()
    );
}

/// Gate 8 line 7, in process: the signing-request route signs the guest's
/// own key for its name only, and the bundle route makes a key whose
/// certificate carries the bundle's label in its subject; both validate
/// for the guest's name under the root.
#[test]
fn the_signing_request_and_bundle_routes_complete() {
    let now = testkit::T0;
    let w = mesh(2, 1, Mode::Automatic, now);
    let suffix = w.roster.authority.suffix.clone();
    let web = w.roster.authority.web.clone().unwrap();
    let suffix_chain = Chain {
        authority: web.authority.clone(),
        renewal: None,
    };
    let host = format!("printer.{suffix}");
    let key = rcgen::KeyPair::generate().unwrap();
    let (signed, none) = pki::guest_certificate(
        &web.authority,
        &w.suffix_key,
        std::slice::from_ref(&host),
        Some(&guest_request(&key, &host)),
        now,
        guests::MANUAL_CERTIFICATE,
    )
    .unwrap();
    assert!(none.is_none());
    let (bundle, made) = pki::guest_certificate(
        &web.authority,
        &w.suffix_key,
        std::slice::from_ref(&host),
        None,
        now,
        guests::MANUAL_CERTIFICATE,
    )
    .unwrap();
    assert!(made.is_some());
    // The suffix authority is the leaf's issuer here; `validates` adds it
    // again as an intermediate, which a path builder ignores.
    for leaf in [&signed, &bundle] {
        assert!(validates(&w.roster, &suffix_chain, leaf, &host, now, true));
    }
    let (_, cert) = x509_parser::parse_x509_certificate(&bundle).unwrap();
    assert!(cert.subject().to_string().contains(pki::BUNDLE_LABEL));
    let (_, cert) = x509_parser::parse_x509_certificate(&signed).unwrap();
    assert!(!cert.subject().to_string().contains("bundle"));
}

/// Found on a real host: after `leave` and uninstall the machine's web key,
/// which certificates still valid for days were issued over, stayed on
/// disk. Leaving replaces it.
#[test]
fn leaving_replaces_the_web_key() {
    let dir = tempfile::tempdir().unwrap();
    let clock: crate::links::Clock = std::sync::Arc::new(|| 1_000);
    let branch = branch::Branch::open(dir.path().join("web"), None, clock).unwrap();
    let file = dir.path().join("web").join("key");
    let (before, bytes) = (branch.point(), std::fs::read(&file).unwrap());
    branch.leave().unwrap();
    assert_ne!(branch.point(), before);
    assert_ne!(std::fs::read(&file).unwrap(), bytes);
}
