//! FreeBSD platform adapter (`rc.d` + `daemon(8)` + `sysrc`, `certctl`, `pf`/`ipfw`, `/etc/hosts`).

use crate::platform::PlatformAdapter;
use crate::platform::common::render_serve_args;
use crate::platform::common::system_command;
use crate::platform::common::{
    HostProbe, InstallApplyReport, SystemTrustError, TrustScope, run_checked,
    set_executable_permissions,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use crate::platform::network_posture::{NetworkPosture, bsd_on};
use std::fs;

use std::path::Path;

const FREEBSD_RC_SCRIPT_PATH: &str = "/usr/local/etc/rc.d/koi";
const FREEBSD_DATA_DIR: &str = "/var/db/koi";
const FREEBSD_CERT_DIR: &str = "/usr/local/share/certs";

/// Level-0 OS family adapter for FreeBSD (`rc.d`, `certctl(8)`, `pf`/`ipfw`, `/etc/hosts`).
#[derive(Debug, Clone)]
pub struct FreeBsdAdapter {
    probe: HostProbe,
}

impl FreeBsdAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self { probe }
    }

    fn detect_firewall_label() -> &'static str {
        if sysrc_enabled("pf_enable") {
            "pf"
        } else if sysrc_enabled("firewall_enable") {
            "ipfw"
        } else {
            "none"
        }
    }
}

fn stub_zone(suffix: &str, port: u16) -> String {
    format!(
        "# Managed by Koi\nserver:\n    do-not-query-localhost: no\n    domain-insecure: \"{suffix}.\"\n    private-domain: \"{suffix}.\"\nstub-zone:\n    name: \"{suffix}.\"\n    stub-addr: 127.0.0.1@{port}\n"
    )
}
fn owned_zone(text: &str, suffix: &str) -> bool {
    let legacy = format!(
        "# Managed by Koi\nforward-zone:\n    name: \"{suffix}.\"\n    forward-addr: 127.0.0.1@53\n"
    );
    text == legacy
        || text
            .trim_end()
            .rsplit_once('@')
            .and_then(|(_, v)| v.parse().ok())
            .is_some_and(|p| text == stub_zone(suffix, p))
}

fn unbound(suffix: &str, port: Option<u16>) -> Result<bool, SystemTrustError> {
    let dir = Path::new("/var/unbound/conf.d");
    if !dir.is_dir() {
        return Ok(false);
    }
    let path = dir.join(format!("koi-{suffix}.conf"));
    let active = system_command("service")
        .args(["local_unbound", "onestatus"])
        .output()
        .is_ok_and(|o| o.status.success());
    let desired = port.filter(|_| active).map(|p| stub_zone(suffix, p));
    let old = crate::platform::common::read_regular_file(&path)?;
    if old
        .as_ref()
        .is_some_and(|bytes| !owned_zone(&String::from_utf8_lossy(bytes), suffix))
    {
        return Err(SystemTrustError::Unsupported(
            "Unmanaged resolver file".into(),
        ));
    }
    let desired = desired.as_deref().map(str::as_bytes);
    if desired == old.as_deref() {
        return Ok(desired.is_some());
    }
    let write = |bytes: Option<&[u8]>| match bytes {
        Some(body) => crate::platform::common::stage_public_file(&path, body),
        None => crate::platform::common::remove_if_present(&path),
    };
    write(desired)?;
    if active {
        for command in ["configtest", "reload"] {
            if let Err(e) = run_checked(
                system_command("service").args(["local_unbound", command]),
                "local_unbound",
            ) {
                write(old.as_deref())?;
                return Err(e);
            }
        }
    }
    if crate::platform::common::read_regular_file(&path)?.as_deref() != desired {
        return Err(SystemTrustError::Unsupported(
            "Unbound configuration changed during reload".into(),
        ));
    }
    Ok(desired.is_some())
}

#[test]
fn scoped_local_unbound_zone() {
    let text = stub_zone("home.internal", 5354);
    for part in [
        "stub-zone:",
        "stub-addr: 127.0.0.1@5354",
        "do-not-query-localhost: no",
        "domain-insecure: \"home.internal.\"",
        "private-domain: \"home.internal.\"",
    ] {
        assert!(text.contains(part));
    }
    assert!(owned_zone(&text, "home.internal"));
    assert!(!owned_zone(&text, "internal"));
}

impl PlatformAdapter for FreeBsdAdapter {
    fn id(&self) -> &'static str {
        "freebsd"
    }

    fn summary(&self) -> String {
        let name = if self.probe.pretty_name.is_empty() {
            "FreeBSD"
        } else {
            self.probe.pretty_name.as_str()
        };
        let fw = Self::detect_firewall_label();
        format!("{name} (rc.d · ca:certctl · fw:{fw} · dns:local_unbound or hosts)")
    }

    fn target_os(&self) -> TargetOs {
        TargetOs::FreeBsd
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        match scope {
            InstallScope::Machine => {
                let bin = "/usr/local/bin/koi";
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::FreeBsd,
                    service_name: "koi (rc.d)".into(),
                    binary_path: bin.into(),
                    data_dir: FREEBSD_DATA_DIR.into(),
                    certmesh_enabled: true,
                    requires_elevation: true,
                    unit_or_task_preview: render_freebsd_rc_script(
                        bin,
                        FREEBSD_DATA_DIR,
                        relaxed_onboarding,
                    ),
                    notes: machine_scope_notes(),
                }
            }
            InstallScope::User => {
                let bin = "~/.local/bin/koi";
                let data = "~/.local/share/koi";
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::FreeBsd,
                    service_name: "koi (user)".into(),
                    binary_path: bin.into(),
                    data_dir: data.into(),
                    certmesh_enabled: false,
                    requires_elevation: false,
                    unit_or_task_preview: format!(
                        "{bin} {}",
                        render_serve_args(scope, data, false).join(" ")
                    ),
                    notes: user_scope_notes(),
                }
            }
        }
    }

    fn detect_network_posture(
        &self,
        link: &crate::kernel::LanLink,
        trusted_fingerprints: &[String],
    ) -> NetworkPosture {
        let route_out = system_command("netstat")
            .args(["-rn", "-f", "inet"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let arp_out = system_command("arp")
            .arg("-an")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        use super::common::signal;
        let media = signal("ifconfig", &[&link.name])
            .as_deref()
            .and_then(super::network_posture::ethernet_media);
        let portable = match signal("kenv", &["smbios.chassis.type"]).as_deref() {
            Some(
                "Desktop"
                | "Low Profile Desktop"
                | "Mini Tower"
                | "Tower"
                | "Rack Mount Chassis"
                | "Server Chassis",
            ) => Some(false),
            Some("Laptop" | "Notebook" | "Portable" | "Tablet" | "Convertible" | "Detachable") => {
                Some(true)
            }
            _ => signal("sysctl", &["-n", "kern.vm_guest"])
                .filter(|s| s != "none")
                .map(|_| false),
        };
        bsd_on(Some(&link.name), &route_out, &arp_out, trusted_fingerprints).with_unix_signals(
            None,
            media,
            portable,
            trusted_fingerprints,
        )
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        match scope {
            TrustScope::Machine => {
                fs::create_dir_all(FREEBSD_CERT_DIR)?;
                let dst = Path::new(FREEBSD_CERT_DIR).join(format!("koi-{suffix}.pem"));
                crate::platform::common::check_anchor(&dst, Some(cert_path))?;
                fs::copy(cert_path, &dst)?;
                run_checked(system_command("certctl").arg("rehash"), "certctl rehash")
            }
            TrustScope::User => Err(SystemTrustError::Unsupported(
                "FreeBSD requires machine trust".into(),
            )),
        }
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        if scope != TrustScope::Machine {
            return Err(SystemTrustError::Unsupported(
                "FreeBSD requires machine trust".into(),
            ));
        }
        {
            let dst = Path::new(FREEBSD_CERT_DIR).join(format!("koi-{suffix}.pem"));
            crate::platform::common::check_anchor(&dst, None)?;
            crate::platform::common::remove_if_present(dst)?;
            crate::platform::common::run_checked(
                system_command("certctl").arg("rehash"),
                "certctl",
            )?;
        }
        Ok(())
    }

    fn retire_anchor(
        &self,
        suffix: &crate::platform::DnsSuffix,
        expected: &std::path::Path,
    ) -> Result<(), SystemTrustError> {
        crate::platform::common::check_anchor(
            &Path::new(FREEBSD_CERT_DIR).join(format!("koi-{suffix}.pem")),
            Some(expected),
        )?;
        self.remove_web_root_cert(TrustScope::Machine, suffix)
    }
    fn native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
        port: u16,
    ) -> Result<crate::platform::DnsMethod, SystemTrustError> {
        if unbound(suffix, Some(port))? {
            return Ok(crate::platform::DnsMethod::Unbound);
        }
        Ok(crate::platform::DnsMethod::Hosts)
    }

    fn remove_native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        unbound(suffix, None).map(|_| ())
    }

    fn installer(&self) -> crate::platform::lifecycle::Installer {
        use crate::platform::lifecycle::Installer;
        Installer::FreeBsd
    }
    fn apply_install_impl(
        &self,
        resolved: &crate::platform::lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        let scope = resolved.plan.scope;
        match scope {
            InstallScope::Machine => {
                let target_bin = self.machine_binary_path();
                let target_bin_str = target_bin.to_string_lossy().into_owned();
                let mut steps = Vec::new();

                let upgrading = Path::new(FREEBSD_RC_SCRIPT_PATH).try_exists()?;
                if resolved.install_binary()? {
                    steps.push(format!("Installed binary to {target_bin_str}"));
                }

                resolved.write_definition(Path::new(FREEBSD_RC_SCRIPT_PATH))?;
                set_executable_permissions(Path::new(FREEBSD_RC_SCRIPT_PATH))?;
                steps.push(format!(
                    "Wrote {FREEBSD_RC_SCRIPT_PATH} (FreeBSD rc.d + daemon(8))"
                ));

                run_checked(
                    system_command("sysrc").arg("koi_enable=YES"),
                    "sysrc koi_enable=YES",
                )?;

                match Self::detect_firewall_label() {
                    "pf" => steps.push(
                        "Detected pf firewall enabled — ensure TCP 5642, 443 and UDP 5353 are permitted on your LAN interface".into(),
                    ),
                    "ipfw" => steps.push(
                        "Detected ipfw firewall enabled — ensure TCP 5642, 443 and UDP 5353 are permitted on your LAN interface".into(),
                    ),
                    _ => steps.push(
                        "No active FreeBSD firewall detected (5642/tcp, 443/tcp, 5353/udp reachable on LAN)".into(),
                    ),
                }

                run_checked(
                    system_command("service")
                        .args(["koi", if upgrading { "restart" } else { "start" }]),
                    "service koi start",
                )?;
                crate::platform::common::run_checked(
                    system_command("service").args(["koi", "status"]),
                    "verify Koi service",
                )?;
                steps.push("Enabled and started FreeBSD rc.d service `koi`".into());

                Ok(InstallApplyReport {
                    scope,
                    os: TargetOs::FreeBsd,
                    adapter_id: self.id().to_owned(),
                    service_name: "koi".into(),
                    installed_binary: target_bin_str,
                    data_dir: FREEBSD_DATA_DIR.into(),
                    steps,
                })
            }
            InstallScope::User => resolved.copy_only(),
        }
    }

    fn apply_uninstall_impl(
        &self,
        scope: InstallScope,
    ) -> Result<crate::platform::lifecycle::Cleanup, SystemTrustError> {
        let mut steps = crate::platform::lifecycle::Cleanup::default();
        if scope == InstallScope::Machine && Path::new(FREEBSD_RC_SCRIPT_PATH).try_exists()? {
            crate::platform::common::run_checked(
                system_command("service").args(["koi", "stop"]),
                "service",
            )?;
            crate::platform::common::run_checked(
                system_command("sysrc").args(["-x", "koi_enable"]),
                "sysrc",
            )?;
            crate::platform::lifecycle::remove_definition(
                Path::new(FREEBSD_RC_SCRIPT_PATH),
                Path::new(FREEBSD_DATA_DIR),
            )?;
            steps.push("Disabled and removed FreeBSD rc.d service".into());
        }
        Ok(steps)
    }
}

/// Renders the canonical FreeBSD `rc.d` service script supervised by `daemon(8)`.
pub fn render_freebsd_rc_script(
    binary_path: &str,
    data_dir: &str,
    relaxed_onboarding: bool,
) -> String {
    let args = render_serve_args(InstallScope::Machine, data_dir, relaxed_onboarding).join(" ");
    format!(
        "#!/bin/sh\n\
# Managed by Koi (ADR-049)\n\n\
# PROVIDE: koi\n\
# REQUIRE: NETWORKING\n\
# KEYWORD: shutdown\n\n\
. /etc/rc.subr\n\n\
name=\"koi\"\n\
rcvar=\"koi_enable\"\n\n\
load_rc_config $name\n\
: ${{koi_enable:=\"NO\"}}\n\n\
pidfile=\"/var/run/${{name}}.pid\"\n\
command=\"/usr/sbin/daemon\"\n\
command_args=\"-f -r -P ${{pidfile}} -o /var/log/koi.log -t koi {binary_path} {args}\"\n\
start_precmd=\"koi_prestart\"\n\n\
koi_prestart()\n\
{{\n\
\tulimit -c 0\n\
\ttouch \"${{pidfile}}\" && chmod 644 \"${{pidfile}}\"\n\
}}\n\n\
run_rc_command \"$1\"\n"
    )
}

fn sysrc_enabled(var: &str) -> bool {
    system_command("sysrc")
        .args(["-n", var])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
}
