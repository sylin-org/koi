//! Reading a Windows security descriptor in SDDL form, as Windows writes it
//! (`ConvertSecurityDescriptorToStringSecurityDescriptorW`): does it admit
//! only Koi's account and the system?
//! Kept apart from the Windows code so it is tested on every system.

/// SIDs a private folder may name: Local System, Administrators, and Koi's
/// own account. SDDL writes the first two as `SY` and `BA`.
const SYSTEM: [&str; 4] = ["SY", "S-1-5-18", "BA", "S-1-5-32-544"];

/// Whether an SDDL string names only `me`, Local System and Administrators,
/// as owner and in every entry of its access list, and (for a folder) the
/// list does not inherit from the parent.
pub(super) fn admits_only(sddl: &str, me: &str, folder: bool) -> Result<(), String> {
    // SDDL writes the service accounts by abbreviation.
    let alias = match me {
        "S-1-5-19" => "LS",
        "S-1-5-20" => "NS",
        _ => me,
    };
    let allowed = |sid: &str| SYSTEM.contains(&sid) || sid == me || sid == alias;
    let owner = sddl
        .strip_prefix("O:")
        .and_then(|s| s.split(['G', 'D']).next())
        .ok_or_else(|| format!("no owner in {sddl}"))?;
    if !allowed(owner) {
        return Err(format!("owned by {owner}"));
    }
    let dacl = sddl
        .split_once("D:")
        .map(|(_, d)| d.split("S:").next().unwrap_or(d))
        .ok_or("no access list")?;
    let (flags, entries) = dacl.split_at(dacl.find('(').unwrap_or(dacl.len()));
    if folder && !flags.contains('P') {
        return Err("the access list inherits from the parent folder".into());
    }
    for entry in entries.split(['(', ')']).filter(|e| !e.is_empty()) {
        let fields: Vec<&str> = entry.split(';').collect();
        let [kind, _, _, _, _, sid] = fields[..] else {
            return Err(format!("unreadable entry {entry}"));
        };
        // A deny entry only takes access away.
        if kind != "D" && !allowed(sid) {
            return Err(format!("an entry admits {sid}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::admits_only;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn only_the_system_administrators_and_this_account_pass() {
        let good = format!("O:{ME}G:{ME}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{ME})");
        assert_eq!(admits_only(&good, ME, true), Ok(()));
        assert_eq!(
            admits_only("O:BAG:SYD:PAI(A;OICI;FA;;;BA)", ME, true),
            Ok(())
        );
        // The entry the review found surviving `/grant:r`.
        let everyone = format!("{good}(A;OICI;FA;;;WD)");
        assert!(admits_only(&everyone, ME, true).unwrap_err().contains("WD"));
        let other_owner = good.replacen(ME, "S-1-5-21-9-9-9-1002", 1);
        assert!(admits_only(&other_owner, ME, true)
            .unwrap_err()
            .contains("owned"));
        let inherits = good.replace("D:PAI", "D:AI");
        assert!(admits_only(&inherits, ME, true).is_err());
        // A file inside inherits its folder's entries.
        assert_eq!(admits_only(&inherits, ME, false), Ok(()));
        let denied = format!("{good}(D;OICI;FA;;;WD)");
        assert_eq!(admits_only(&denied, ME, true), Ok(()));
        // The Windows service runs as its virtual service account,
        // `NT SERVICE\koi` (D1), never as LocalService, which many services
        // share. Its SID is derived from the service name, the one
        // `sc.exe showsid koi` prints.
        const KOI: &str = "S-1-5-80-4147420339-2925370546-1730851133-1378922482-1581299532";
        let service =
            format!("O:{KOI}G:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{KOI})");
        assert_eq!(admits_only(&service, KOI, true), Ok(()));
        assert!(admits_only(&service, ME, true).is_err());
        // A folder LocalService (LS) may reach is not private to Koi's account.
        let shared = format!("{service}(A;OICI;FA;;;LS)");
        assert!(admits_only(&shared, KOI, true).unwrap_err().contains("LS"));
    }
}
