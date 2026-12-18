//! Founding and the sheet, on the operator's side (plan Phase 3).
//!
//! Founding runs in the command-line process, not in the service: the
//! words are generated there, shown once as the sheet, checked by typing
//! back a sample, and used for one signature, the first roster's. The
//! service never sees them. It makes the operator key beforehand, shows
//! only its public half, and keeps it sealed by the operating system once
//! the first roster arrives (`runtime`).
//!
//! The sheet check reads the first roster and signs nothing.
//!
//! The security key's co-signature goes through the SSH agent
//! (`ssh-keygen -Y sign`). Row 0.4 has not passed: no hardware key was
//! tested, so the co-signature is offered as untested on hardware. The
//! Gate 3 test uses a software stand-in that sets the touch flag with no
//! touch, and says so; it lives in the test, not here.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{
    Result,
    document::{
        self as doc, Authority, Cosigner, Duties, Evidence, Head, KeyId, Member, Mode, OperatorKey,
        PublicKey, RecoveryKey, RecoveryRole, Role, Roster,
    },
    words::Secret,
};

/// How many words of the sheet are typed back at founding.
pub const TYPE_BACK: usize = 3;

/// The first roster: the recovery key, this computer's operator key, and
/// this computer as the one member, a keeper.
#[allow(clippy::too_many_arguments)]
pub fn first_roster(
    recovery: PublicKey,
    operator: PublicKey,
    machine: KeyId,
    name: &str,
    suffix: &str,
    window_s: u32,
    signed_at_ms: u64,
    cosigner: Option<Cosigner>,
    mode: Mode,
) -> Roster {
    let mut roster = Roster {
        head: Head {
            epoch: 0,
            number: 0,
            signed_at_ms,
            link: None,
        },
        authority: Authority {
            recovery: vec![RecoveryKey {
                role: RecoveryRole::Recovery,
                key: recovery,
            }],
            operators: vec![OperatorKey {
                key: operator,
                name: name.into(),
            }],
            cosigner,
            stamp_window_s: window_s,
            suffix: suffix.into(),
            web: None,
        },
        members: vec![Member {
            key: machine,
            name: name.into(),
            duties: Duties(Duties::KEEPER),
            evidence: Evidence::Recovery,
            role: Role::Member,
            web: None,
            renewal: None,
            guest: None,
        }],
        guests: Vec::new(),
        removed: Vec::new(),
        restored: Vec::new(),
        mode,
        join: None,
        revocations: None,
    };
    roster.normalize();
    roster
}

/// The first roster signed by the recovery key the words derive. Every
/// rule of the format is applied to the body before it is signed.
pub fn sign_first(roster: &Roster, secret: &Secret) -> Result<Vec<u8>> {
    Roster::parse(&roster.encode())?;
    let key = secret.recovery_key()?;
    Ok(doc::signed_roster(roster, &key, Vec::new())?)
}

/// The sheet as printed once: the mesh, the pin and the 24 numbered words.
pub fn sheet(mesh: &str, pin: &doc::Hash, words: &str) -> String {
    let list: Vec<&str> = words.split(' ').collect();
    let mut out = format!(
        "Koi recovery sheet\nMesh: {mesh}\nPin:  {}\nWords:\n",
        doc::hex(pin)
    );
    for (row, chunk) in list.chunks(4).enumerate() {
        let cells: Vec<String> = chunk
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{:>2}. {w:<10}", row * 4 + i + 1))
            .collect();
        out.push_str("  ");
        out.push_str(cells.join(" ").trim_end());
        out.push('\n');
    }
    out.push_str("Write these down. They are shown once and can take over the mesh.\n");
    out
}

/// `count` distinct positions below `of`, uniformly drawn, in order.
pub fn sample(count: usize, of: usize) -> Result<Vec<usize>> {
    assert!(count <= of && of > 0 && of <= 256);
    let mut picked = Vec::new();
    while picked.len() < count {
        let mut b = [0u8; 1];
        aws_lc_rs::rand::fill(&mut b).map_err(|_| "No random source")?;
        let i = b[0] as usize;
        if i >= of * (256 / of) {
            continue;
        }
        let i = i % of;
        if !picked.contains(&i) {
            picked.push(i);
        }
    }
    picked.sort_unstable();
    Ok(picked)
}

/// Whether a sheet's pin and words belong to the mesh whose first roster
/// is `first_frame`: the pin is that roster's hash, and the words derive a
/// recovery key it names. Signs nothing.
pub fn sheet_matches(first_frame: &[u8], pin_hex: &str, words: &str) -> Result<bool> {
    let body = doc::Envelope::split(first_frame)?.body;
    if doc::hex(&doc::roster_hash(body)) != pin_hex.trim().to_ascii_lowercase() {
        return Ok(false);
    }
    let Ok(secret) = Secret::from_words(words) else {
        return Ok(false);
    };
    let public = secret.recovery_public()?;
    Ok(Roster::parse(body)?
        .authority
        .recovery
        .iter()
        .any(|k| k.role == RecoveryRole::Recovery && k.key == public))
}

/// This computer's name for the roster, from the host name, as a DNS label.
pub fn default_name() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .unwrap_or_else(|_| "operator".into());
    let name: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let name: String = name.trim_matches('-').chars().take(63).collect();
    let name = name.trim_matches('-').to_owned();
    if name.is_empty() {
        "operator".into()
    } else {
        name
    }
}

/// Reads an OpenSSH `sk-ecdsa-sha2-nistp256@openssh.com` public key line:
/// string type, string "nistp256", string point, string application.
pub fn read_security_key(path: &Path) -> Result<Cosigner> {
    let line = std::fs::read_to_string(path)?;
    let mut fields = line.split_whitespace();
    if fields.next().unwrap_or("").as_bytes() != crate::cosign::KEY_TYPE {
        return Err("The security key must be an sk-ecdsa-sha2-nistp256@openssh.com key".into());
    }
    let blob = STANDARD.decode(fields.next().ok_or("No key in the .pub file")?)?;
    let mut r = &blob[..];
    let mut string = || -> Result<Vec<u8>> {
        if r.len() < 4 {
            return Err("Truncated security key".into());
        }
        let n = u32::from_be_bytes(r[..4].try_into().expect("4")) as usize;
        let v = r.get(4..4 + n).ok_or("Truncated security key")?.to_vec();
        r = &r[4 + n..];
        Ok(v)
    };
    if string()? != crate::cosign::KEY_TYPE || string()? != b"nistp256" {
        return Err("Not a P-256 security key".into());
    }
    let point: [u8; doc::POINT] = string()?
        .try_into()
        .map_err(|_| "Not an uncompressed P-256 point")?;
    let application = String::from_utf8(string()?).map_err(|_| "Bad application string")?;
    Ok(Cosigner { point, application })
}

/// Asks the SSH agent's security key to co-sign `message` through
/// `ssh-keygen -Y sign`, and returns the signature blob from inside the
/// SSHSIG. Untested on hardware until row 0.4 passes.
pub fn cosign_with_agent(public_key: &Path, message: &[u8]) -> Result<Vec<u8>> {
    let folder = scratch_folder()?;
    let file = folder.join("roster.msg");
    let result = (|| -> Result<Vec<u8>> {
        std::fs::write(&file, message)?;
        let status = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n"])
            .arg(std::str::from_utf8(doc::label::COSIGN_NAMESPACE).expect("ascii"))
            .arg("-f")
            .arg(public_key)
            .arg(&file)
            .status()?;
        if !status.success() {
            return Err("The security key did not sign".into());
        }
        let armored = std::fs::read_to_string(file.with_extension("msg.sig"))?;
        let b64: String = armored
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let sshsig = STANDARD.decode(b64.trim())?;
        let mut r = sshsig
            .strip_prefix(b"SSHSIG")
            .ok_or("Not an SSH signature")?;
        let mut take = |n: usize| -> Result<&[u8]> {
            if r.len() < n {
                return Err("Truncated SSH signature".into());
            }
            let (a, b) = r.split_at(n);
            r = b;
            Ok(a)
        };
        take(4)?; // version
        // public key, namespace, reserved, hash algorithm, then the
        // signature: the last of five strings.
        let mut last = &[][..];
        for _ in 0..5 {
            let n = u32::from_be_bytes(take(4)?.try_into().expect("4")) as usize;
            last = take(n)?;
        }
        Ok(last.to_vec())
    })();
    let _ = std::fs::remove_dir_all(&folder);
    result
}

fn scratch_folder() -> Result<PathBuf> {
    let mut name = [0u8; 8];
    aws_lc_rs::rand::fill(&mut name).map_err(|_| "No random source")?;
    let dir = std::env::temp_dir().join(format!("koi-cosign-{}", doc::hex(&name)));
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gate 3: the sheet check accepts the right words and refuses one
    /// wrong word. It reads a first roster and nothing else, so it signs
    /// nothing by construction. Keys are generated here.
    #[test]
    fn the_sheet_check_accepts_the_right_words_and_refuses_one_wrong_word() {
        use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
        let secret = Secret::generate().unwrap();
        let operator = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let roster = first_roster(
            secret.recovery_public().unwrap(),
            PublicKey::from_slice(operator.public_key().as_ref()).unwrap(),
            [9; 32],
            "op",
            "home.internal",
            crate::chain::DEFAULT_STAMP_WINDOW_S,
            1,
            None,
            Mode::Manual,
        );
        let frame = sign_first(&roster, &secret).unwrap();
        let pin = doc::roster_hash(doc::Envelope::split(&frame).unwrap().body);
        let words = secret.words();
        assert!(sheet_matches(&frame, &doc::hex(&pin), &words).unwrap());
        // One word replaced by another list word: refused, whether the
        // checksum happens to hold or not.
        let list: Vec<&str> = words.split(' ').collect();
        let other = Secret::generate().unwrap();
        let others = other.words();
        let replacement = others.split(' ').find(|w| *w != list[4]).unwrap();
        let mut changed = list.clone();
        changed[4] = replacement;
        assert!(!sheet_matches(&frame, &doc::hex(&pin), &changed.join(" ")).unwrap());
        assert!(!sheet_matches(&frame, &doc::hex(&[0; 32]), &words).unwrap());
    }
}
