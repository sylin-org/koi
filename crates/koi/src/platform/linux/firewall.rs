//! Only withdraw rules we added. A port number alone is not an ownership claim.
use super::{SystemTrustError as Error, run_checked, system_command};
use crate::platform::{common, lifecycle::Cleanup};
use std::path::Path;

const SERVICES: [(&str, &str); 3] = [
    ("5642/tcp", "Koi Certmesh Peer"),
    ("443/tcp", "Koi Pond HTTPS"),
    ("5353/udp", "Koi mDNS"),
];

fn query(cmd: &str, args: &[&str]) -> Result<String, Error> {
    let out = system_command(cmd).args(args).output()?;
    if !out.status.success() {
        return Err(Error::CommandFailed {
            cmd: cmd.into(),
            detail: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    String::from_utf8(out.stdout)
        .map_err(|_| Error::Unsupported("Invalid firewall inventory".into()))
}

#[derive(Debug, PartialEq, Eq)]
enum Rule {
    Owned,
    Shared,
    Absent,
}
fn classify(rules: &str, args: &[&str], label: &str) -> Rule {
    let command = format!("ufw {}", args.join(" "));
    let mut result = Rule::Absent;
    for line in rules.lines().map(str::trim) {
        let (rule, comment) = line.split_once(" comment ").unwrap_or((line, ""));
        if rule == command {
            if comment.trim_matches(['\'', '"']) != label {
                return Rule::Shared;
            }
            result = Rule::Owned;
        }
    }
    result
}

fn ufw(args: &[&str], label: &str, remove: bool) -> Result<(), Error> {
    let state = classify(&query("ufw", &["show", "added"])?, args, label);
    match (remove, state) {
        (true, Rule::Owned) => {
            run_checked(system_command("ufw").arg("delete").args(args), "ufw delete")
        }
        (false, Rule::Absent) => run_checked(
            system_command("ufw").args(args).args(["comment", label]),
            "ufw allow",
        ),
        _ => Ok(()),
    }
}

pub(super) fn bridge(iface: &str, port: u16, remove: bool) -> Result<(), Error> {
    ufw(
        &[
            "allow",
            "in",
            "on",
            iface,
            "to",
            "any",
            "port",
            &port.to_string(),
            "proto",
            "tcp",
        ],
        "Koi Container Bridge",
        remove,
    )
}
pub(super) fn install_ufw() -> Result<(), Error> {
    for (port, label) in SERVICES {
        ufw(&["allow", port], label, false)?;
    }
    Ok(())
}
pub(super) fn remove_ufw(steps: &mut Cleanup) {
    for (port, label) in SERVICES {
        steps.record(
            format!("Clear managed UFW rule {port}"),
            ufw(&["allow", port], label, true),
        );
    }
    for iface in crate::kernel::lan::WORKLOAD_BRIDGES {
        steps.record(
            format!("Clear managed UFW bridge {iface}"),
            bridge(iface, koi_wire::DEFAULT_HTTP_PORT, true),
        );
    }
}

// firewalld has no per-port comment. Record the exact zone and lifetime
// of an addition. Never claim a port already allowed by the administrator.
pub(super) fn firewalld(data: &Path, port: &str, runtime: bool, remove: bool) -> Result<(), Error> {
    let lifetime = if runtime { "runtime" } else { "permanent" };
    let receipt = data.join(format!(
        "firewalld-{lifetime}-{}.zone",
        port.replace('/', "-")
    ));
    let prior = common::read_regular_file(&receipt)?;
    if remove && prior.is_none() {
        return Ok(());
    }
    let zone = if runtime {
        "docker".into()
    } else if remove {
        String::from_utf8(prior.clone().unwrap_or_default()).unwrap_or_default()
    } else {
        query("firewall-cmd", &["--get-default-zone"])?
            .trim()
            .to_owned()
    };
    if zone.is_empty()
        || !zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || prior.as_deref().is_some_and(|v| v != zone.as_bytes())
    {
        return Err(Error::Unsupported(
            "Invalid or changed firewalld zone. Review the port receipt.".into(),
        ));
    }
    let zone_arg = format!("--zone={zone}");
    let mut flags = vec![zone_arg.as_str()];
    if !runtime {
        flags.push("--permanent")
    }
    let mut list = flags.clone();
    list.push("--list-ports");
    let present = query("firewall-cmd", &list)?
        .split_whitespace()
        .any(|value| value == port);
    if present == remove {
        let operation = if remove { "remove" } else { "add" };
        run_checked(
            system_command("firewall-cmd")
                .args(flags)
                .arg(format!("--{operation}-port={port}")),
            "firewall-cmd",
        )?;
        if !remove {
            common::stage_public_file(&receipt, zone.as_bytes())?;
        }
    }
    if remove {
        common::remove_if_present(receipt)?;
    }
    Ok(())
}

pub(super) fn install_firewalld(data: &Path) -> Result<(), Error> {
    for (port, _) in SERVICES {
        firewalld(data, port, false, false)?;
    }
    run_checked(
        system_command("firewall-cmd").arg("--reload"),
        "firewalld reload",
    )
}
pub(super) fn remove_firewalld(data: &Path, steps: &mut Cleanup) {
    steps.record(
        "Clear managed Docker bridge allowance".into(),
        firewalld(data, "5641/tcp", true, true),
    );
    for (port, _) in SERVICES {
        steps.record(
            format!("Clear managed firewalld {port}"),
            firewalld(data, port, false, true),
        );
    }
    steps.record(
        "Reload firewalld".into(),
        run_checked(
            system_command("firewall-cmd").arg("--reload"),
            "firewalld reload",
        ),
    );
}
#[test]
fn ufw_does_not_claim_shared_rules() {
    let check = |s| classify(s, &["allow", "443/tcp"], "Koi Pond HTTPS");
    assert_eq!(
        check("ufw allow 443/tcp comment 'Koi Pond HTTPS'"),
        Rule::Owned
    );
    assert_eq!(check("ufw allow 443/tcp"), Rule::Shared);
    assert_eq!(check("ufw allow 443/tcp comment 'personal'"), Rule::Shared);
    assert_eq!(
        check("ufw allow 1443/tcp comment 'Koi Pond HTTPS'"),
        Rule::Absent
    );
}
