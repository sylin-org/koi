//! Which web root a staged proof allows the system to trust (plan row 0.10,
//! Linux candidate). Koi's own account cannot write the system trust store,
//! so Koi stages the proof it holds and a root-owned step installs the web
//! root only if the proof verifies from the pin root recorded at founding.
//!
//! The web root sits in the roster's authority, which only a recovery-level
//! key changes (format section 5; R9): an operator key, and so a
//! compromised Koi account, cannot put another root there. A proof for
//! another mesh, a proof that does not verify, and anything that is not a
//! proof are refused, and nothing is installed.
//!
//! The staged file is the `proof` answer of the local authority:
//! `{"proof": ["<base64 frame>", ...]}`.

use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{
    Result,
    chain::Proof,
    document::{Fault, Hash},
};

/// The staged proof's largest size: a whole proof in base64, with room.
pub const MAX_STAGED_BYTES: usize = crate::chain::MAX_PROOF_BYTES / 3 * 4 + 64 * 1024;

/// The web root a verified proof allows, and the roster that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    /// The naming roster's `(epoch, number)`: the root step refuses one
    /// older than the root it last installed, so a replayed proof cannot
    /// bring back a retired root.
    pub at: (u64, u64),
    /// The web root, a DER certificate.
    pub root: Vec<u8>,
    /// The mesh's DNS suffix, for the name rule.
    pub suffix: String,
    /// The authorities a member saw that the verified roster refuses
    /// (`crate::web::distrusted`). Empty from [`web_root_of`].
    pub distrusted: Vec<Vec<u8>>,
}

/// The web root the newest roster of `frames` carries, when the frames
/// verify from `pin`.
pub fn web_root_of(pin: &Hash, frames: &[&[u8]]) -> Result<Allowed> {
    let proof = Proof::verify(pin, frames)?;
    let roster = &proof.roster.roster;
    let web = roster
        .authority
        .web
        .as_ref()
        .ok_or("The mesh's roster carries no web root")?;
    Ok(Allowed {
        at: (roster.head.epoch, roster.head.number),
        root: web.root.clone(),
        suffix: roster.authority.suffix.clone(),
        distrusted: Vec::new(),
    })
}

/// As [`web_root_of`], from a staged file's bytes.
pub fn web_root_of_staged(pin: &Hash, staged: &[u8]) -> Result<Allowed> {
    if staged.len() > MAX_STAGED_BYTES {
        return Err(Fault("proof-size").into());
    }
    let value: serde_json::Value =
        serde_json::from_slice(staged).map_err(|_| "The staged file is not a proof")?;
    let frames = value["proof"]
        .as_array()
        .ok_or("The staged file is not a proof")?
        .iter()
        .map(|f| {
            f.as_str()
                .and_then(|s| STANDARD.decode(s).ok())
                .ok_or("The staged file is not a proof")
        })
        .collect::<std::result::Result<Vec<Vec<u8>>, _>>()?;
    let frames: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let mut allowed = web_root_of(pin, &frames)?;
    // Phase 7: the authorities the member saw, which the root step may
    // refuse only as the verified roster says.
    let seen: Vec<Vec<u8>> = value["seen"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(crate::web::MAX_SEEN)
                .filter_map(|f| f.as_str().and_then(|s| STANDARD.decode(s).ok()))
                .collect()
        })
        .unwrap_or_default();
    if !seen.is_empty() {
        let proof = Proof::verify(pin, &frames)?;
        allowed.distrusted = crate::web::distrusted(&proof.roster.roster, &seen);
    }
    Ok(allowed)
}

/// The root step's record: the newest roster a root came from, and the
/// root installed now, if any. Root-owned, but read by a root-run step, so
/// it is read as hostile and bounded like a staged proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub at: (u64, u64),
    pub root: Option<Vec<u8>>,
    /// The suffix the name rule answers for, while one is set.
    pub suffix: Option<String>,
    /// Every authority the step has refused: kept, so a later proof that
    /// no longer carries the revocation list cannot bring one back.
    pub distrusted: Vec<Vec<u8>>,
}

impl Record {
    /// The record once `allowed` is installed over what `before` records.
    /// Refused when its roster is older than the one behind the installed
    /// root, so a replayed proof cannot bring a retired root back. What was
    /// refused once stays refused under the same root: when that would
    /// pass [`crate::web::MAX_SEEN`], the step is refused and the record
    /// kept whole, never trimmed; a new root starts an empty list.
    pub fn after(before: Option<&Record>, allowed: &Allowed) -> Result<Record> {
        if before.is_some_and(|b| allowed.at < b.at) {
            return Err("the staged roster is older than the installed root's".into());
        }
        let mut distrusted: Vec<Vec<u8>> = before
            .filter(|b| b.root.as_deref() == Some(allowed.root.as_slice()))
            .map(|b| b.distrusted.clone())
            .unwrap_or_default();
        for d in &allowed.distrusted {
            if !distrusted.contains(d) {
                distrusted.push(d.clone());
            }
        }
        if distrusted.len() > crate::web::MAX_SEEN {
            return Err(format!(
                "this web root would have more than {} distrusted authorities, the most Koi \
                 keeps; replacing the web root (koi certmesh replace-web-root) clears them",
                crate::web::MAX_SEEN
            )
            .into());
        }
        Ok(Record {
            at: allowed.at,
            root: Some(allowed.root.clone()),
            suffix: Some(allowed.suffix.clone()),
            distrusted,
        })
    }

    /// Reads a record's bytes: `{"at": [epoch, number], "root": "<base64>"|null}`.
    pub fn parse(bytes: &[u8]) -> Result<Record> {
        if bytes.len() > MAX_STAGED_BYTES {
            return Err(Fault("proof-size").into());
        }
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| "Not a web-root record")?;
        let at = value["at"]
            .as_array()
            .filter(|a| a.len() == 2)
            .and_then(|a| Some((a[0].as_u64()?, a[1].as_u64()?)))
            .ok_or("Not a web-root record")?;
        let root = match &value["root"] {
            serde_json::Value::Null => None,
            serde_json::Value::String(text) => {
                Some(STANDARD.decode(text).map_err(|_| "Not a web-root record")?)
            }
            _ => return Err("Not a web-root record".into()),
        };
        let suffix = value["suffix"].as_str().map(str::to_owned);
        let distrusted = match &value["distrusted"] {
            serde_json::Value::Null => Vec::new(),
            serde_json::Value::Array(list) => list
                .iter()
                .take(crate::web::MAX_SEEN)
                .map(|v| {
                    v.as_str()
                        .and_then(|t| STANDARD.decode(t).ok())
                        .ok_or("Not a web-root record")
                })
                .collect::<std::result::Result<_, _>>()?,
            _ => return Err("Not a web-root record".into()),
        };
        Ok(Record {
            at,
            root,
            suffix,
            distrusted,
        })
    }

    /// The record's bytes, which [`Record::parse`] reads back.
    pub fn to_bytes(&self) -> Vec<u8> {
        let value = serde_json::json!({
            "at": [self.at.0, self.at.1],
            "root": self.root.as_ref().map(|der| STANDARD.encode(der)),
            "suffix": self.suffix,
            "distrusted": self.distrusted.iter().map(|d| STANDARD.encode(d)).collect::<Vec<_>>(),
        });
        serde_json::to_vec(&value).expect("a JSON value serializes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        document::{Roster, WebRoot},
        testkit::{self, Mesh, authority, epoch_start, genesis_head, roster, seeded, sign},
    };

    /// TEST values standing in for certificates: the check reads them as
    /// bytes and installs nothing.
    const ROOT_A: &[u8] = b"TEST web root A";
    const ROOT_B: &[u8] = b"TEST web root B";

    fn web(root: &[u8]) -> Option<WebRoot> {
        Some(WebRoot {
            root: root.to_vec(),
            authority: b"TEST web authority".to_vec(),
        })
    }

    /// A first roster carrying `root`, signed by the mesh's recovery key.
    fn genesis_with(mesh: &Mesh, root: &[u8]) -> (Hash, Vec<u8>) {
        let mut auth = authority(&mesh.recovery, &[&mesh.operators[0]]);
        auth.web = web(root);
        let r = roster(genesis_head(testkit::T0), auth, mesh.members(&[0]), vec![]);
        let frame = sign(&r, &mesh.recovery);
        (testkit::hash_of(&frame), frame)
    }

    fn staged(frames: &[&[u8]]) -> Vec<u8> {
        let list: Vec<String> = frames.iter().map(|f| STANDARD.encode(f)).collect();
        serde_json::to_vec(&serde_json::json!({ "proof": list })).unwrap()
    }

    /// Row 0.10 candidate: the pinned mesh's root is allowed and a recovery
    /// key's new epoch replaces it; a root an operator key signed into the
    /// authority, a proof for another mesh, a broken proof and a bare
    /// certificate are refused.
    #[test]
    fn only_the_pinned_meshs_root_is_allowed() {
        let mesh = Mesh::new();
        let (pin, first) = genesis_with(&mesh, ROOT_A);
        assert_eq!(web_root_of(&pin, &[&first]).unwrap().root, ROOT_A);
        assert_eq!(
            web_root_of_staged(&pin, &staged(&[&first])).unwrap().root,
            ROOT_A
        );

        // Replaced by the recovery key in a new epoch.
        let mut next_auth = authority(&mesh.recovery, &[&mesh.operators[0]]);
        next_auth.web = web(ROOT_B);
        let next = epoch_start(
            pin,
            &first,
            &first,
            1,
            next_auth,
            mesh.members(&[0]),
            vec![],
            vec![],
            &mesh.recovery,
            None,
        );
        let b = web_root_of(&pin, &[&first, &next]).unwrap();
        assert_eq!(b.root, ROOT_B);
        // The root step orders what it installs by the naming roster.
        assert!(b.at > web_root_of(&pin, &[&first]).unwrap().at);

        // An operator key (what a compromised Koi account holds) putting
        // another root in the authority within the epoch.
        let previous =
            Roster::parse(crate::document::Envelope::split(&first).unwrap().body).unwrap();
        let mut forged = roster(
            testkit::linked_head(0, 1, testkit::T0 + 1, pin, pin, pin),
            previous.authority.clone(),
            mesh.members(&[0]),
            vec![],
        );
        // Control: the same operator-signed roster, authority untouched, is
        // a good proof, so the refusal below is the changed root.
        let control = sign(&forged, &mesh.operators[0]);
        assert_eq!(web_root_of(&pin, &[&first, &control]).unwrap().root, ROOT_A);
        forged.authority.web = web(ROOT_B);
        let forged = sign(&forged, &mesh.operators[0]);
        assert!(web_root_of(&pin, &[&first, &forged]).is_err());

        // Another mesh's proof, signed by its own recovery key.
        let other = Mesh {
            recovery: seeded(0x77),
            ..Mesh::new()
        };
        let (_, foreign) = genesis_with(&other, ROOT_B);
        assert!(web_root_of(&pin, &[&foreign]).is_err());

        // A broken proof, and a bare certificate staged as if it were one.
        let mut broken = first.clone();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(web_root_of(&pin, &[&broken]).is_err());
        assert!(web_root_of_staged(&pin, ROOT_A).is_err());
    }

    /// The root step's record (Linux and Windows): a proof older than the
    /// one behind the installed root is refused, so a replayed proof cannot
    /// bring a retired root back; what was refused stays refused under the
    /// same root and is dropped with it.
    #[test]
    fn a_replayed_older_proof_brings_no_retired_root_back() {
        let allowed = |at, root: &[u8], distrusted: &[&[u8]]| Allowed {
            at,
            root: root.to_vec(),
            suffix: "home.internal".into(),
            distrusted: distrusted.iter().map(|d| d.to_vec()).collect(),
        };
        let newer = Record::after(None, &allowed((1, 3), ROOT_B, &[b"x"])).unwrap();
        assert!(Record::after(Some(&newer), &allowed((0, 9), ROOT_A, &[])).is_err());
        let same_root = Record::after(Some(&newer), &allowed((1, 4), ROOT_B, &[b"y"])).unwrap();
        assert_eq!(same_root.distrusted, vec![b"x".to_vec(), b"y".to_vec()]);
        let new_root = Record::after(Some(&newer), &allowed((2, 0), ROOT_A, &[])).unwrap();
        assert!(new_root.distrusted.is_empty());
        // Past the bound the step is refused, not trimmed: nothing
        // distrusted once is dropped to make room.
        let many: Vec<Vec<u8>> = (0..crate::web::MAX_SEEN as u32)
            .map(|i| i.to_le_bytes().to_vec())
            .collect();
        let full = Allowed {
            distrusted: many,
            ..allowed((1, 5), ROOT_B, &[])
        };
        let full = Record::after(None, &full).unwrap();
        let err = Record::after(Some(&full), &allowed((1, 6), ROOT_B, &[b"z"])).unwrap_err();
        assert!(err.to_string().contains("replace-web-root"), "{err}");
        assert!(Record::after(Some(&full), &allowed((2, 0), ROOT_A, &[b"z"])).is_ok());
    }

    /// Lab fixtures for `scripts/lab/certmesh-account.sh`, never run here:
    /// with `KOI_LAB_WEB_ROOT` naming a folder holding `a.der` and `b.der`
    /// (throwaway certificates the lab makes), writes `pin` (hex) and the
    /// staged files `a.json` (the pinned mesh, root A), `b.json` (the same
    /// mesh, replaced by root B in a new epoch), `forged.json` (root B put
    /// in by an operator key), `foreign.json` (another mesh carrying root
    /// B) and `bare.json` (not a proof).
    #[test]
    #[ignore = "lab fixtures: run by scripts/lab/certmesh-account.sh"]
    fn lab_write_web_root_fixtures() {
        let Ok(dir) = std::env::var("KOI_LAB_WEB_ROOT") else {
            return;
        };
        let dir = std::path::Path::new(&dir);
        let a = std::fs::read(dir.join("a.der")).unwrap();
        let b = std::fs::read(dir.join("b.der")).unwrap();
        let mesh = Mesh::new();
        let (pin, first) = genesis_with(&mesh, &a);
        let mut next_auth = authority(&mesh.recovery, &[&mesh.operators[0]]);
        next_auth.web = web(&b);
        let next = epoch_start(
            pin,
            &first,
            &first,
            1,
            next_auth,
            mesh.members(&[0]),
            vec![],
            vec![],
            &mesh.recovery,
            None,
        );
        let previous =
            Roster::parse(crate::document::Envelope::split(&first).unwrap().body).unwrap();
        let mut forged = roster(
            testkit::linked_head(0, 1, testkit::T0 + 1, pin, pin, pin),
            previous.authority.clone(),
            mesh.members(&[0]),
            vec![],
        );
        forged.authority.web = web(&b);
        let forged = sign(&forged, &mesh.operators[0]);
        let other = Mesh {
            recovery: seeded(0x77),
            ..Mesh::new()
        };
        let (_, foreign) = genesis_with(&other, &b);
        let write = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).unwrap();
        write("pin", crate::document::hex(&pin).as_bytes());
        write("a.json", &staged(&[&first]));
        write("b.json", &staged(&[&first, &next]));
        write("forged.json", &staged(&[&first, &forged]));
        write("foreign.json", &staged(&[&foreign]));
        write("bare.json", &a);
    }
}
