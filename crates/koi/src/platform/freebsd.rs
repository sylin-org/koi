//! FreeBSD platform adapter (`rc.d` + `daemon(8)` + `sysrc`, `certctl`, `pf`/`ipfw`, `/etc/hosts`).

use crate::platform::PlatformAdapter;
use crate::platform::common::system_command;
use crate::platform::common::{
    HostProbe, InstallApplyReport, SystemTrustError, TrustScope, run_checked, same_path,
    set_executable_permissions, strip_managed_hosts_file, sync_managed_hosts_file,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use crate::platform::network_posture::{NetworkPosture, bsd_on};
use std::fs;
use std::net::IpAddr;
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
        format!("{name} (rc.d · ca:certctl · fw:{fw} · dns:hosts)")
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
                        "{bin} serve --bind 127.0.0.1:5641 --data-dir {data} --no-certmesh"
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
        bsd_on(Some(&link.name), &route_out, &arp_out, trusted_fingerprints)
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
            crate::platform::common::remove_if_present(dst)?;
            crate::platform::common::run_checked(
                system_command("certctl").arg("rehash"),
                "certctl",
            )?;
        }
        Ok(())
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
        _dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        sync_managed_hosts_file(suffix, host_records)?;
        Ok("hosts".to_owned())
    }

    fn remove_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        strip_managed_hosts_file(suffix)
    }

    fn apply_install_impl(
        &self,
        scope: InstallScope,
        source_binary: &Path,
        relaxed_onboarding: bool,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        match scope {
            InstallScope::Machine => {
                let target_bin = self.machine_binary_path();
                let target_bin_str = target_bin.to_string_lossy().into_owned();
                let mut steps = Vec::new();

                if Path::new(FREEBSD_RC_SCRIPT_PATH).try_exists()? {
                    crate::platform::common::run_checked(
                        system_command("service").args(["koi", "stop"]),
                        "service",
                    )?;
                }
                if let Some(parent) = target_bin.parent() {
                    fs::create_dir_all(parent)?;
                }
                if !same_path(source_binary, &target_bin) {
                    fs::copy(source_binary, &target_bin)?;
                }
                set_executable_permissions(&target_bin)?;
                steps.push(format!("Installed binary to {target_bin_str}"));

                fs::create_dir_all(FREEBSD_DATA_DIR)?;

                let rc_script =
                    render_freebsd_rc_script(&target_bin_str, FREEBSD_DATA_DIR, relaxed_onboarding);
                fs::create_dir_all("/usr/local/etc/rc.d")?;
                fs::write(FREEBSD_RC_SCRIPT_PATH, rc_script.as_bytes())?;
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
                    system_command("service").args(["koi", "start"]),
                    "service koi start",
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
            InstallScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                let target_bin = home.join(".local/bin/koi");
                let data_dir = home.join(".local/share/koi");
                let target_bin_str = target_bin.to_string_lossy().into_owned();
                let data_dir_str = data_dir.to_string_lossy().into_owned();

                if let Some(parent) = target_bin.parent() {
                    fs::create_dir_all(parent)?;
                }
                if !same_path(source_binary, &target_bin) {
                    fs::copy(source_binary, &target_bin)?;
                }
                set_executable_permissions(&target_bin)?;
                fs::create_dir_all(&data_dir)?;
                Ok(InstallApplyReport {
                    scope,
                    os: TargetOs::FreeBsd,
                    adapter_id: self.id().to_owned(),
                    service_name: "koi-user".into(),
                    installed_binary: target_bin_str,
                    data_dir: data_dir_str,
                    steps: vec![
                        "Installed unprivileged user binary to ~/.local/bin/koi".into(),
                        "Run `koi serve` to start in user scope (no elevation required)".into(),
                    ],
                })
            }
        }
    }

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        let mut steps = Vec::new();
        if scope == InstallScope::Machine {
            if Path::new(FREEBSD_RC_SCRIPT_PATH).try_exists()? {
                crate::platform::common::run_checked(
                    system_command("service").args(["koi", "stop"]),
                    "service",
                )?;
            }
            crate::platform::common::run_checked(
                system_command("sysrc").args(["-x", "koi_enable"]),
                "sysrc",
            )?;
            crate::platform::common::remove_if_present(FREEBSD_RC_SCRIPT_PATH)?;
            crate::platform::common::remove_if_present(self.machine_binary_path())?;
            steps.push(format!(
                "Stopped, disabled, and removed FreeBSD rc.d service `koi` and {}",
                self.machine_binary_path().display()
            ));
        } else {
            let home = crate::platform::common::user_directory("HOME")?;
            crate::platform::common::remove_if_present(home.join(".local/bin/koi"))?;
            steps.push("Removed ~/.local/bin/koi".into());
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
    let onboarding_flag = if relaxed_onboarding {
        " --onboarding relaxed"
    } else {
        ""
    };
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
command_args=\"-f -r -P ${{pidfile}} -o /var/log/koi.log -t koi {binary_path} serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir {data_dir} --auto-system-trust{onboarding_flag}\"\n\
start_precmd=\"koi_prestart\"\n\n\
koi_prestart()\n\
{{\n\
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
