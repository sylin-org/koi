#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! The installer's first question (plan Phase 4, ADR-049): Koi for this
//! user, the default, or for the whole machine. And the firewall step a
//! whole-machine install takes on Linux: Koi's peer port, the guest port
//! and DNS opened for private networks on the firewalls the support
//! matrix's Linux row meets (UFW and firewalld), recorded, and closed again
//! at uninstall. Windows takes the same step through its own firewall rules
//! (`windows.rs`).

use std::io::{self, BufRead, IsTerminal, Write};

/// Who an install is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    User,
    Machine,
}

/// The question, and what the whole machine adds.
pub const QUESTION: &str = "Install Koi for this user, or for the whole machine?\n  \
    1) For this user (the default): starts when you log on, needs no administrator.\n  \
    2) For the whole machine: adds Certmesh, DNS on port 53, and opens Koi's peer port, \
    guest port and DNS in the firewall for private networks. Needs an administrator.\n\
    Choose 1 or 2 [1]: ";

/// What `koi install` says when no flag chooses and no one is at a
/// terminal to ask: it never assumes (the owner's ruling, 2026-12-18).
pub const NO_ONE_TO_ASK: &str = "Koi can be installed for this user or for the whole machine, and \
    there is no terminal to ask which. Nothing was installed. Run it again with one of:\n  \
    --user     for this user: starts when you log on, needs no administrator\n  \
    --machine  for the whole machine: Certmesh, DNS on port 53 and the firewall step\n  \
    --force    the default, for this user, without asking";

/// Decides the scope from the flags, asking when none says. `--force`
/// takes the default, this user, without asking; with no flag and no one
/// at the terminal nothing is installed. An install that carries a join
/// string is for the whole machine.
pub fn choose(
    user: bool,
    machine: bool,
    join: bool,
    force: bool,
    asked: Option<&mut dyn BufRead>,
) -> anyhow::Result<Scope> {
    if user && (machine || join) {
        anyhow::bail!(
            "An install that carries a join string is for the whole machine; drop --user"
        );
    }
    if machine || join {
        return Ok(Scope::Machine);
    }
    if user || force {
        return Ok(Scope::User);
    }
    let Some(input) = asked else {
        anyhow::bail!("{NO_ONE_TO_ASK}");
    };
    eprint!("{QUESTION}");
    io::stderr().flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    match line.trim() {
        "" | "1" | "user" => Ok(Scope::User),
        "2" | "machine" => Ok(Scope::Machine),
        other => anyhow::bail!("Not a choice: {other}. Nothing was installed"),
    }
}

/// The scope for this run: asks on an interactive terminal.
pub fn resolve(user: bool, machine: bool, join: bool, force: bool) -> anyhow::Result<Scope> {
    let stdin = io::stdin();
    if !user && !machine && !join && !force && stdin.is_terminal() {
        let mut lock = stdin.lock();
        return choose(user, machine, join, force, Some(&mut lock));
    }
    choose(user, machine, join, force, None)
}

// ------------------------------------------------------------ firewall

/// The private networks the peer port is opened for.
pub const PRIVATE_NETWORKS: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// The comment UFW keeps beside each rule Koi adds.
pub const UFW_COMMENT: &str = "koi-certmesh-peer";

/// A firewall the step knows how to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Firewall {
    Ufw,
    Firewalld,
}

/// One port the step opens: its number, `tcp` or `udp`, and what it is for.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Port {
    pub port: u16,
    pub proto: String,
    pub what: String,
}

impl Port {
    pub fn tcp(port: u16, what: &str) -> Self {
        Self {
            port,
            proto: "tcp".into(),
            what: what.into(),
        }
    }
    pub fn udp(port: u16, what: &str) -> Self {
        Self {
            port,
            proto: "udp".into(),
            what: what.into(),
        }
    }
}

/// The ports a whole-machine install opens: the peer port, so members can
/// call it; the guest port, where the guest-issuer duty serves ACME to
/// appliances; and DNS, where the LAN-names duty answers mesh names for
/// devices without Koi. Koi's DNS refuses clients outside private
/// networks. Nothing listens on the guest port unless this machine holds
/// that duty.
pub fn ports_for(peer: u16, guest: u16, dns: Option<u16>) -> Vec<Port> {
    let mut out = vec![
        Port::tcp(peer, "Certmesh peer"),
        Port::tcp(guest, "Certmesh guests"),
    ];
    if let Some(dns) = dns {
        out.push(Port::udp(dns, "DNS"));
        out.push(Port::tcp(dns, "DNS"));
    }
    out
}

/// What the step changed, kept so uninstall removes exactly that. A record
/// from before the guest port and DNS holds the peer port alone.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Opened {
    pub firewall: Firewall,
    pub port: u16,
    #[serde(default)]
    pub ports: Vec<Port>,
}

impl Opened {
    pub fn ports(&self) -> Vec<Port> {
        if self.ports.is_empty() {
            vec![Port::tcp(self.port, "Certmesh peer")]
        } else {
            self.ports.clone()
        }
    }
}

/// The commands that open (`add`) or close `ports` on `firewall`.
pub fn commands(firewall: Firewall, ports: &[Port], add: bool) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for p in ports {
        // The peer port keeps the comment it always had, so rules an older
        // install added are recognised.
        let comment = if p.what == "Certmesh peer" {
            UFW_COMMENT.to_owned()
        } else {
            format!("koi-{}", p.what.to_ascii_lowercase().replace(' ', "-"))
        };
        out.extend(port_commands(firewall, p.port, &p.proto, &comment, add));
    }
    if firewall == Firewall::Firewalld && !out.is_empty() {
        out.push(vec!["firewall-cmd".into(), "--reload".into()]);
    }
    out
}

fn port_commands(
    firewall: Firewall,
    port: u16,
    proto: &str,
    comment: &str,
    add: bool,
) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    match firewall {
        Firewall::Ufw => {
            for net in PRIVATE_NETWORKS {
                let mut c: Vec<String> = vec!["ufw".into()];
                if !add {
                    c.push("delete".into());
                }
                c.extend(
                    [
                        "allow",
                        "from",
                        net,
                        "to",
                        "any",
                        "port",
                        &port.to_string(),
                        "proto",
                        proto,
                        "comment",
                        comment,
                    ]
                    .map(String::from),
                );
                out.push(c);
            }
        }
        Firewall::Firewalld => {
            for net in PRIVATE_NETWORKS {
                let family = if net.contains(':') { "ipv6" } else { "ipv4" };
                out.push(vec![
                    "firewall-cmd".into(),
                    "--permanent".into(),
                    if add {
                        "--add-rich-rule".into()
                    } else {
                        "--remove-rich-rule".into()
                    },
                    format!(
                        "rule family=\"{family}\" source address=\"{net}\" port port=\"{port}\" \
                         protocol=\"{proto}\" accept"
                    ),
                ]);
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    /// Where the step records what it opened.
    pub const RECORD: &str = "/etc/koi/firewall-step.json";

    /// The configuration the system service reads (its unit sets
    /// `XDG_CONFIG_HOME=/etc`), where install writes the port run it chose.
    pub const SERVICE_CONFIG: &str = "/etc/koi/config.toml";

    /// The peer port of the run written to `config`, if it declares one.
    /// Install may shift the whole run when a port is taken, so the
    /// firewall opens this, not the port the installer was started with.
    pub fn written_peer_port(config: &Path) -> Option<u16> {
        crate::platform::recipes::ports_from_config_body(config)
            .ok()
            .flatten()
            .map(|(_, peer, _)| peer)
    }

    fn run(argv: &[String]) -> io::Result<std::process::Output> {
        Command::new(&argv[0]).args(&argv[1..]).output()
    }

    /// The active firewall, if one the step knows is running.
    pub fn active() -> Option<Firewall> {
        let said = |argv: &[&str]| {
            Command::new(argv[0])
                .args(&argv[1..])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        };
        if said(&["ufw", "status"]).is_some_and(|s| s.contains("Status: active")) {
            return Some(Firewall::Ufw);
        }
        if said(&["firewall-cmd", "--state"]).is_some_and(|s| s.trim() == "running") {
            return Some(Firewall::Firewalld);
        }
        None
    }

    fn summary(ports: &[Port]) -> String {
        ports
            .iter()
            .map(|p| format!("{} {} {}", p.what, p.proto.to_uppercase(), p.port))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Opens `ports` (the peer port first) for private networks on the
    /// active firewall and records them. With no active firewall there is
    /// nothing to open.
    pub fn open(ports: &[Port]) -> anyhow::Result<()> {
        let Some(firewall) = active() else {
            println!(
                "  Firewall: no active UFW or firewalld; nothing to open for {}",
                summary(ports)
            );
            return Ok(());
        };
        // Recorded first, so uninstall removes whatever part was opened.
        let record = serde_json::to_vec(&Opened {
            firewall,
            port: ports.first().map_or(0, |p| p.port),
            ports: ports.to_vec(),
        })?;
        if let Some(folder) = Path::new(RECORD).parent() {
            std::fs::create_dir_all(folder)?;
        }
        std::fs::write(RECORD, record)?;
        for argv in commands(firewall, ports, true) {
            let out = run(&argv)?;
            if !out.status.success() {
                anyhow::bail!(
                    "The firewall step failed ({}): {}. Run `koi uninstall`, or install again \
                     with --no-firewall and open {} by hand",
                    argv.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim(),
                    summary(ports)
                );
            }
        }
        println!(
            "  Firewall: {} opened for private networks ({firewall:?})",
            summary(ports)
        );
        Ok(())
    }

    /// Closes what `open` recorded, and forgets it.
    pub fn close() -> anyhow::Result<()> {
        let bytes = match std::fs::read(RECORD) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let opened: Opened = serde_json::from_slice(&bytes)?;
        let ports = opened.ports();
        let mut failed = Vec::new();
        for argv in commands(opened.firewall, &ports, false) {
            match run(&argv) {
                Ok(out) if out.status.success() => {}
                _ => failed.push(argv.join(" ")),
            }
        }
        if !failed.is_empty() {
            anyhow::bail!(
                "Closing Koi's ports in the firewall failed; remove these rules by hand: {}",
                failed.join("; ")
            );
        }
        std::fs::remove_file(RECORD)?;
        println!(
            "  Firewall: {} closed ({:?})",
            summary(&ports),
            opened.firewall
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The question's default is this user and a join string means the
    /// whole machine. With no flag and no one at the terminal nothing is
    /// installed; `--force` takes the default without asking (the owner's
    /// ruling, 2026-12-18).
    #[test]
    fn the_install_scope_follows_the_rulings() {
        let mut empty: &[u8] = b"\n";
        assert_eq!(
            choose(false, false, false, false, Some(&mut empty)).unwrap(),
            Scope::User
        );
        let mut two: &[u8] = b"2\n";
        assert_eq!(
            choose(false, false, false, false, Some(&mut two)).unwrap(),
            Scope::Machine
        );
        assert_eq!(
            choose(false, false, true, false, None).unwrap(),
            Scope::Machine
        );
        let refused = choose(false, false, false, false, None).unwrap_err();
        assert!(
            refused.to_string().contains("Nothing was installed"),
            "{refused}"
        );
        assert_eq!(
            choose(false, false, false, true, None).unwrap(),
            Scope::User
        );
        assert!(choose(true, false, true, false, None).is_err());
    }

    /// Gate 4, firewall: what is opened is closed by the same rules, and
    /// only for private networks. A record from before the guest port and
    /// DNS closes the peer port alone.
    #[test]
    fn the_firewall_step_closes_exactly_what_it_opens() {
        let ports = ports_for(5642, 5646, Some(53));
        let old: Opened = serde_json::from_str(r#"{"firewall":"ufw","port":5642}"#).unwrap();
        assert_eq!(old.ports(), vec![Port::tcp(5642, "Certmesh peer")]);
        for fw in [Firewall::Ufw, Firewall::Firewalld] {
            let open = commands(fw, &ports, true);
            let close = commands(fw, &ports, false);
            assert_eq!(open.len(), close.len());
            let verbs = ["delete", "--add-rich-rule", "--remove-rich-rule"];
            for (o, c) in open.iter().zip(&close) {
                let o: Vec<_> = o.iter().filter(|a| !verbs.contains(&a.as_str())).collect();
                let c: Vec<_> = c.iter().filter(|a| !verbs.contains(&a.as_str())).collect();
                assert_eq!(o, c);
            }
            let all = open.concat().join(" ");
            for net in PRIVATE_NETWORKS {
                assert!(all.contains(net), "{fw:?} {net}");
            }
            assert!(!all.contains("0.0.0.0/0") && !all.contains("::/0"));
        }
    }

    /// Found on a real host: another program held 5641, install shifted
    /// the run to 5651-5654 and wrote it, and the firewall step still
    /// opened 5642, read from the configuration it was started with.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_firewall_opens_the_peer_port_install_wrote() {
        let dir = koi_common::test::ensure_data_dir("koi-install-scope-tests");
        let shifted = dir.join("shifted.toml");
        std::fs::write(
            &shifted,
            "version = 1\nport = 5651\npeer_port = 5652\nacme_port = 5653\n",
        )
        .unwrap();
        assert_eq!(linux::written_peer_port(&shifted), Some(5652));
        let none = dir.join("no-ports.toml");
        std::fs::write(&none, "version = 1\n").unwrap();
        assert_eq!(linux::written_peer_port(&none), None);
        assert_eq!(linux::written_peer_port(&dir.join("missing.toml")), None);
    }
}
