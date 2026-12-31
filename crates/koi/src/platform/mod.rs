//! OS platform boundary built on a layered [`PlatformAdapter`] architecture:
//!
//! - **Level 0 (OS Family Base)**: [`windows::WindowsAdapter`], [`macos::MacOsAdapter`],
//!   and [`linux::LinuxDefaultAdapter`] (used directly with zero overrides by Debian,
//!   Ubuntu, Arch/CachyOS, and standard Fedora/RHEL).
//! - **Level 1 (Archetype Overrides)**: [`linux::immutable::ImmutableLinuxAdapter`] wraps
//!   [`linux::LinuxDefaultAdapter`] and overrides only writable binary path selection,
//!   SELinux context restoration (`restorecon -F`), and rootless Podman discovery.
//! - **Level 2 (Distro Overrides)**: add only when a specific distro truly diverges.
//!
//! Boundary law: never imports `network`, `certmesh`, `workloads`, or `surfaces`.

pub mod ca_bundle;
pub mod common;
pub mod custody;
pub(crate) mod departure;
pub mod freebsd;
mod hostname_events;
pub(crate) use hostname_events::machine;
pub mod install;
pub mod lifecycle;
pub mod linux;
pub mod macos;
pub mod network_posture;
pub(crate) mod profile;
pub mod sd_notify;
pub mod seal;
pub mod windows;

pub use common::{
    DnsSuffix, HostProbe, InstallApplyReport, LinuxCaStore, LinuxFirewall, LinuxInitSystem,
    SystemTrustError, SystemTrustStatus, TrustScope, classify_linux_firewall,
    detect_local_hostname, harden_process_memory, is_container_bridge_interface,
    is_process_elevated, parse_os_release, sanitize_suffix, splice_managed_hosts_block,
    strip_managed_hosts_block,
};

use crate::platform::freebsd::FreeBsdAdapter;
use crate::platform::install::{InstallPlan, InstallScope, TargetOs, sha256_hex};
use crate::platform::linux::LinuxDefaultAdapter;
use crate::platform::linux::immutable::ImmutableLinuxAdapter;
use crate::platform::linux::nixos::NixOsLinuxAdapter;
use crate::platform::linux::openrc::OpenRcLinuxAdapter;
use crate::platform::linux::runit::RunitLinuxAdapter;
use crate::platform::macos::MacOsAdapter;
use crate::platform::network_posture::{NetworkPosture, NetworkProfile, evaluate_home_safety};
use crate::platform::windows::WindowsAdapter;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Local resolver policy is independent of zone publication and TLS trust.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum OsDns {
    #[default]
    Auto,
    Native,
    Hosts,
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsMethod {
    Off,
    NrptNative,
    NrptUnavailable,
    CompetingDns,
    Unbound,
    Hosts,
    Resolved,
    Nrpt,
    MacResolver,
}
impl DnsMethod {
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Unbound => "local_unbound",
            Self::NrptUnavailable => "hosts (NRPT unavailable)",
            Self::NrptNative => "nrpt",
            Self::CompetingDns => "hosts (competing global DNS=)",
            Self::Hosts => "hosts",
            Self::Resolved => "systemd-resolved",
            Self::Nrpt => "nrpt+hosts",
            Self::MacResolver => "macos-resolver",
        }
    }
    pub fn uses_hosts(self) -> bool {
        matches!(
            self,
            Self::Hosts | Self::Nrpt | Self::NrptUnavailable | Self::CompetingDns
        )
    }
}
#[derive(Debug)]
pub enum BridgeScan {
    Unsupported,
    Observed(Vec<(String, Ipv4Addr)>),
}

/// Unified OS capability contract implemented by each platform adapter.
pub trait PlatformAdapter: Send + Sync + std::fmt::Debug {
    /// Stable identifier (e.g. `"windows"`, `"macos"`, `"linux-default"`, `"linux-immutable"`).
    fn id(&self) -> &'static str;

    /// Human-readable one-line summary shown in `koi install` and diagnostics.
    fn summary(&self) -> String;

    /// Target OS family.
    fn target_os(&self) -> TargetOs;

    /// Whole-machine binary installation path chosen by this adapter.
    fn machine_binary_path(&self) -> PathBuf {
        match self.target_os() {
            TargetOs::Windows => PathBuf::from(r"C:\Program Files\Koi\koi.exe"),
            TargetOs::MacOs | TargetOs::Linux | TargetOs::FreeBsd => {
                PathBuf::from("/usr/local/bin/koi")
            }
        }
    }

    /// Native backend and supported installation policy.
    fn installer(&self) -> lifecycle::Installer;
    /// Default layout template. Use [`lifecycle::resolve`] for effective options and paths.
    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan;

    /// Probes the current OS network profile and gateway MAC to evaluate home-LAN
    /// safety against `trusted_fingerprints`.
    fn detect_network_posture(
        &self,
        _link: &crate::kernel::LanLink,
        trusted_fingerprints: &[String],
    ) -> NetworkPosture {
        let (is_home_safe, reason) =
            evaluate_home_safety(NetworkProfile::Unknown, None, trusted_fingerprints);
        NetworkPosture {
            profile: NetworkProfile::Unknown,
            gateway_ip: None,
            gateway_mac: None,
            fingerprint: None,
            is_home_safe,
            reason,
        }
    }

    /// Installs a PEM certificate file into the OS trust store (low-level hook).
    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &DnsSuffix,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError>;

    /// Removes a Koi Web Root CA certificate from the OS trust store (low-level hook).
    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &DnsSuffix,
    ) -> Result<(), SystemTrustError>;

    /// Native trust stores verify their own receipts. File adapters compare the exact anchor.
    fn retire_anchor(&self, suffix: &DnsSuffix, _expected: &Path) -> Result<(), SystemTrustError> {
        self.remove_web_root_cert(TrustScope::Machine, suffix)
    }

    /// Live file used by the OS resolver. Never audit a staged configuration input.
    fn managed_hosts_path(&self) -> PathBuf {
        common::os_hosts_path()
    }

    /// Upsert a native suffix rule, returning Hosts only when unavailable.
    fn native_dns(&self, suffix: &DnsSuffix, port: u16) -> Result<DnsMethod, SystemTrustError>;
    fn remove_native_dns(&self, suffix: &DnsSuffix) -> Result<(), SystemTrustError>;

    fn sync_hosts(
        &self,
        suffix: &DnsSuffix,
        records: &[(String, IpAddr)],
    ) -> Result<(), SystemTrustError> {
        common::sync_hosts_at(&self.managed_hosts_path(), suffix, records)?;
        Ok(())
    }

    fn remove_split_dns_impl(&self, suffix: &DnsSuffix) -> Result<(), SystemTrustError> {
        let hosts = self.sync_hosts(suffix, &[]);
        let native = self.remove_native_dns(suffix);
        hosts.and(native)
    }

    /// Installs and starts the OS service/task (low-level hook).
    fn apply_install_impl(
        &self,
        resolved: &lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError>;

    /// Stops and removes the OS service/task (low-level hook).
    fn apply_uninstall_impl(
        &self,
        scope: InstallScope,
    ) -> Result<lifecycle::Cleanup, SystemTrustError>;

    /// Discovers local container bridge IPv4 addresses (Linux `docker0`/`podman0`).
    fn discover_container_bridges(&self) -> std::io::Result<crate::platform::BridgeScan> {
        Ok(BridgeScan::Unsupported)
    }

    /// Ensures an interface-scoped host firewall rule allows container bridge traffic.
    fn ensure_container_bridge_firewall_rule(
        &self,
        _iface: &str,
        _port: u16,
    ) -> Result<(), SystemTrustError> {
        Ok(())
    }
}

/// Validates and installs a space's Web Root CA using the active [`PlatformAdapter`].
pub fn install_web_root_ca(
    adapter: &dyn PlatformAdapter,
    scope: TrustScope,
    suffix: &str,
    web_root_pem: &str,
    cert_dir: &Path,
) -> Result<String, SystemTrustError> {
    if !crate::web_pki::root_valid(web_root_pem) {
        return Err(SystemTrustError::InvalidPem);
    }
    let suffix = DnsSuffix::new(suffix)?;
    if scope == TrustScope::Machine && !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "machine-wide Web Root CA installation requires Administrator/root privileges".into(),
        ));
    }
    fs::create_dir_all(cert_dir)?;
    let cert_path = cert_dir.join(format!("koi-web-root-{suffix}.crt"));
    fs::write(&cert_path, web_root_pem.as_bytes())?;
    let sha256 = sha256_hex(web_root_pem.as_bytes());
    adapter.install_web_root_cert(scope, &suffix, &cert_path)?;
    Ok(sha256)
}

/// Removes a space's Web Root CA using the active [`PlatformAdapter`].
pub fn remove_web_root_ca(
    adapter: &dyn PlatformAdapter,
    scope: TrustScope,
    suffix: &str,
) -> Result<(), SystemTrustError> {
    let suffix = DnsSuffix::new(suffix)?;
    if scope == TrustScope::Machine && !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "removing a machine-wide Web Root CA requires Administrator/root privileges".into(),
        ));
    }
    adapter.remove_web_root_cert(scope, &suffix)
}

/// Configures OS split-DNS / hosts resolution for `*.<suffix>` via `adapter`.
pub fn sync_split_dns(
    adapter: &dyn PlatformAdapter,
    suffix: &str,
    dns_bind_port: Option<u16>,
    host_records: &[(String, IpAddr)],
) -> Result<crate::platform::DnsMethod, SystemTrustError> {
    let suffix = DnsSuffix::new(suffix)?;
    if !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "OS split-DNS setup requires Administrator/root privileges".into(),
        ));
    }
    let method = select_dns(adapter, &suffix, dns_bind_port, OsDns::Auto)?;
    adapter.sync_hosts(
        &suffix,
        if method.uses_hosts() {
            host_records
        } else {
            &[]
        },
    )?;
    Ok(method)
}

/// Choose the resolver before touching a legacy fence. Errors installing a
/// supported rule cannot be treated as successful native migration.
pub(crate) fn select_dns(
    adapter: &dyn PlatformAdapter,
    suffix: &DnsSuffix,
    port: Option<u16>,
    mode: OsDns,
) -> Result<DnsMethod, SystemTrustError> {
    if mode == OsDns::Off {
        return Ok(DnsMethod::Off);
    }
    let windows = adapter.target_os() == TargetOs::Windows;
    let port = port.filter(|&p| p != 0 && (!windows || p == 53));
    let native = match (mode, port) {
        (OsDns::Native, None) => DnsMethod::Hosts,
        (OsDns::Hosts, _) | (_, None) => {
            adapter.remove_native_dns(suffix)?;
            DnsMethod::Hosts
        }
        (_, Some(port)) => match adapter.native_dns(suffix, port) {
            Err(err) if windows && mode == OsDns::Auto => {
                tracing::warn!(%err,"NRPT unavailable, using ephemeral hosts");
                DnsMethod::NrptUnavailable
            }
            result => result?,
        },
    };
    dns_policy(mode, native)
}

fn dns_policy(mode: OsDns, native: DnsMethod) -> Result<DnsMethod, SystemTrustError> {
    match (mode, native) {
        (OsDns::Native, DnsMethod::Hosts) => Err(SystemTrustError::Unsupported(
            "Native OS DNS requires an active resolver and a compatible loopback listener".into(),
        )),
        (OsDns::Native, DnsMethod::CompetingDns) => Err(SystemTrustError::Unsupported(
            "Competing global DNS= servers can misroute this suffix".into(),
        )),
        (OsDns::Native, DnsMethod::Nrpt) => Ok(DnsMethod::NrptNative),
        _ => Ok(native),
    }
}

/// Removes OS split-DNS / hosts entries for `suffix` via `adapter`.
pub fn remove_split_dns(
    adapter: &dyn PlatformAdapter,
    suffix: &str,
) -> Result<(), SystemTrustError> {
    let suffix = DnsSuffix::new(suffix)?;
    if !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "removing OS split-DNS requires Administrator/root privileges".into(),
        ));
    }
    adapter.remove_split_dns_impl(&suffix)
}

/// Installs Koi under ADR-049 progressive privilege using `adapter`.
pub fn apply_install(
    adapter: &dyn PlatformAdapter,
    scope: InstallScope,
    source_binary: &Path,
    relaxed_onboarding: bool,
) -> Result<InstallApplyReport, SystemTrustError> {
    let resolved = lifecycle::resolve(
        adapter,
        scope,
        source_binary,
        lifecycle::Options {
            relaxed: relaxed_onboarding,
            ..Default::default()
        },
    )?;
    lifecycle::execute(adapter, &resolved, |_| {
        Err(std::io::Error::other(
            "Use the CLI to enable journal sealing",
        ))
    })
}

/// Uninstalls Koi and optional OS trust/DNS artifacts using `adapter`.
pub fn apply_uninstall(
    adapter: &dyn PlatformAdapter,
    scope: InstallScope,
    suffix: Option<&str>,
) -> Result<lifecycle::Cleanup, SystemTrustError> {
    if scope == InstallScope::Machine && !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "uninstalling a whole-machine service requires Administrator/root privileges".into(),
        ));
    }
    let suffix = suffix.map(DnsSuffix::new).transpose()?;
    let certs = (scope == InstallScope::Machine && suffix.is_none())
        .then(|| PathBuf::from(adapter.plan_install(scope, false).data_dir).join("certs"));
    let mut steps = lifecycle::remove(adapter, scope)?;
    if !steps.complete() {
        if suffix.is_some() || certs.is_some() {
            steps.retained("Deferred DNS and trust removal until service cleanup succeeds".into());
        }
        return Ok(steps);
    }
    if let Some(certs) = certs {
        common::report_step(
            &mut steps,
            "Retire recorded machine DNS, hosts and Web Roots".into(),
            departure::reconcile_with(adapter, &certs, None, true).map_err(Into::into),
        );
    }
    if let Some(suffix) = suffix {
        if scope == InstallScope::Machine {
            common::report_step(
                &mut steps,
                format!("Remove split DNS and hosts entries for .{suffix}"),
                adapter.remove_split_dns_impl(&suffix),
            );
        }
        let trust = if scope == InstallScope::Machine {
            TrustScope::Machine
        } else {
            TrustScope::User
        };
        common::report_step(
            &mut steps,
            format!("Remove Web Root CA for .{suffix}"),
            adapter.remove_web_root_cert(trust, &suffix),
        );
    }
    Ok(steps)
}

/// Pure, deterministic adapter resolver from a [`HostProbe`].
pub fn select_adapter(probe: &HostProbe) -> Box<dyn PlatformAdapter> {
    match probe.os {
        TargetOs::Windows => Box::new(WindowsAdapter::new()),
        TargetOs::MacOs => Box::new(MacOsAdapter::new()),
        TargetOs::FreeBsd => Box::new(FreeBsdAdapter::new(probe.clone())),
        TargetOs::Linux => {
            if probe.is_nixos() {
                Box::new(NixOsLinuxAdapter::new(probe.clone()))
            } else if probe.is_immutable_linux() {
                Box::new(ImmutableLinuxAdapter::new(probe.clone()))
            } else if probe.init_system == LinuxInitSystem::OpenRc {
                Box::new(OpenRcLinuxAdapter::new(probe.clone()))
            } else if probe.init_system == LinuxInitSystem::Runit {
                Box::new(RunitLinuxAdapter::new(probe.clone()))
            } else {
                Box::new(LinuxDefaultAdapter::new(probe.clone()))
            }
        }
    }
}

static CURRENT_ADAPTER: OnceLock<Box<dyn PlatformAdapter>> = OnceLock::new();

/// Returns the cached [`PlatformAdapter`] selected for the running host.
pub fn current_adapter() -> &'static dyn PlatformAdapter {
    CURRENT_ADAPTER
        .get_or_init(|| select_adapter(&HostProbe::detect()))
        .as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::linux::{
        render_linux_machine_service_unit, render_linux_nftables_rules,
        render_systemd_resolved_dropin,
    };
    use crate::platform::windows::windows_nrpt_upsert_script;
    use std::net::Ipv4Addr;

    #[test]
    fn systemd_preserves_user_paths_as_single_arguments() {
        let unit =
            linux::render_linux_user_service_unit("/home/a b/bin/koi", "/home/a b/%share/data");
        assert!(unit.contains("ExecStart=\"/home/a b/bin/koi\" serve"));
        assert!(unit.contains("--data-dir \"/home/a b/%%share/data\" --no-certmesh"));
    }

    #[test]
    fn service_arguments_match_on_all_adapters() {
        let probe = linux_probe("linux", "Linux");
        let adapters: Vec<Box<dyn PlatformAdapter>> = vec![
            Box::new(MacOsAdapter::new()),
            Box::new(WindowsAdapter::new()),
            Box::new(FreeBsdAdapter::new(probe.clone())),
            Box::new(LinuxDefaultAdapter::new(probe.clone())),
            Box::new(ImmutableLinuxAdapter::new(probe.clone())),
            Box::new(NixOsLinuxAdapter::new(probe.clone())),
            Box::new(OpenRcLinuxAdapter::new(probe.clone())),
            Box::new(RunitLinuxAdapter::new(probe)),
        ];
        for adapter in adapters {
            for scope in [InstallScope::Machine, InstallScope::User] {
                for relaxed in [true, false] {
                    let plan = adapter.plan_install(scope, relaxed);
                    let mut expected = common::render_serve_args(scope, &plan.data_dir, relaxed);
                    if adapter.target_os() == TargetOs::Windows && scope == InstallScope::Machine {
                        expected = common::windows_machine_args(
                            &plan.data_dir,
                            &lifecycle::Options {
                                relaxed,
                                ..Default::default()
                            },
                        );
                    }
                    assert!(
                        plan.unit_or_task_preview
                            .replace('"', "")
                            .contains(&expected.join(" ")),
                        "{}",
                        plan.adapter_id
                    );
                    assert_eq!(
                        expected.iter().any(|a| a == "--onboarding"),
                        scope == InstallScope::Machine && relaxed
                    );
                    assert_eq!(
                        expected.iter().any(|a| a == "--no-certmesh"),
                        scope == InstallScope::User
                    );
                }
            }
        }
    }
    #[test]
    fn user_binary_install_is_repeatable_and_missing_source_keeps_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("source");
        let dest = dir.path().join("bin/program");
        let data = dir.path().join("data");
        let receipt = data.join("digest");
        fs::write(&input, b"release").unwrap();
        assert!(common::install_recorded_binary(&input, &dest, &data, &receipt).unwrap());
        assert!(data.is_dir());
        assert!(!common::install_recorded_binary(&dest, &dest, &data, &receipt).unwrap());
        fs::remove_file(input.clone()).unwrap();
        assert!(common::install_recorded_binary(&input, &dest, &data, &receipt).is_err());
        assert_eq!(fs::read(dest).unwrap(), b"release");
    }
    fn linux_probe(distro_id: &str, pretty: &str) -> HostProbe {
        HostProbe {
            os: TargetOs::Linux,
            distro_id: distro_id.to_owned(),
            distro_id_like: String::new(),
            pretty_name: pretty.to_owned(),
            is_ostree_booted: false,
            usr_is_readonly: false,
            usr_local_writable: true,
            opt_writable: true,
            selinux_enforcing: false,
            init_system: LinuxInitSystem::Systemd,
            firewall: LinuxFirewall::None,
            ca_store: LinuxCaStore::Debian,
            has_systemd_resolved: true,
        }
    }

    #[test]
    fn select_adapter_routes_windows_macos_standard_linux_and_immutable_linux() {
        let win = select_adapter(&HostProbe {
            os: TargetOs::Windows,
            ..linux_probe("windows", "Windows")
        });
        assert_eq!(win.id(), "windows");

        let mac = select_adapter(&HostProbe {
            os: TargetOs::MacOs,
            ..linux_probe("macos", "macOS")
        });
        assert_eq!(mac.id(), "macos");
        assert_eq!(
            mac.machine_binary_path(),
            PathBuf::from(mac.plan_install(InstallScope::Machine, false).binary_path)
        );

        let fbsd = select_adapter(&HostProbe {
            os: TargetOs::FreeBsd,
            ..linux_probe("freebsd", "FreeBSD 15.2-RELEASE")
        });
        assert_eq!(fbsd.id(), "freebsd");
        assert!(fbsd.summary().contains("certctl"));
        assert!(fbsd.summary().contains("rc.d"));
        let fbsd_plan = fbsd.plan_install(InstallScope::Machine, true);
        assert!(fbsd_plan.unit_or_task_preview.contains("# PROVIDE: koi"));
        assert!(fbsd_plan.unit_or_task_preview.contains("/var/db/koi"));
        assert!(
            fbsd_plan
                .unit_or_task_preview
                .contains("--onboarding relaxed")
        );

        // Debian and CachyOS/Arch use LinuxDefaultAdapter directly with zero overrides.
        let debian = select_adapter(&linux_probe("debian", "Debian GNU/Linux 13"));
        assert_eq!(debian.id(), "linux-default");
        assert_eq!(
            debian.machine_binary_path(),
            PathBuf::from("/usr/local/bin/koi")
        );

        let cachy = select_adapter(&HostProbe {
            ca_store: LinuxCaStore::Arch,
            firewall: LinuxFirewall::Ufw,
            ..linux_probe("cachyos", "CachyOS")
        });
        assert_eq!(cachy.id(), "linux-default");

        let void = select_adapter(&HostProbe {
            init_system: LinuxInitSystem::Runit,
            ca_store: LinuxCaStore::Debian,
            has_systemd_resolved: false,
            ..linux_probe("void", "Void Linux")
        });
        assert_eq!(void.id(), "linux-runit");
        let void_plan = void.plan_install(InstallScope::Machine, true);
        assert!(
            void_plan
                .unit_or_task_preview
                .contains("exec /usr/local/bin/koi serve")
        );
        assert!(
            void_plan
                .unit_or_task_preview
                .contains("--onboarding relaxed")
        );

        let nixos = select_adapter(&HostProbe {
            has_systemd_resolved: false,
            ca_store: LinuxCaStore::None,
            ..linux_probe("nixos", "NixOS 26.11 (Zokor)")
        });
        assert_eq!(nixos.id(), "linux-nixos");
        assert_eq!(
            nixos.machine_binary_path(),
            PathBuf::from("/var/lib/koi/bin/koi")
        );
        let nix_plan = nixos.plan_install(InstallScope::Machine, true);
        assert!(
            nix_plan
                .unit_or_task_preview
                .contains("systemd.services.koi")
        );
        assert!(
            nix_plan
                .unit_or_task_preview
                .contains("config.security.pki.caBundle")
        );
        assert_eq!(nixos.managed_hosts_path(), common::os_hosts_path());
        let module = &nix_plan.unit_or_task_preview;
        assert!(!module.contains(r#"environment.etc."hosts".mode"#));
        assert!(module.contains("services.resolved"));
        assert!(module.contains("127.0.0.1:5354"));
        assert!(!module.contains("hosts-extra"));
        assert!(!module.contains("networking.extraHosts"));
        assert!(module.contains(r#"CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];"#));
        let sample_cfg = "{\n  imports = [\n    ./hardware-configuration.nix\n  ];\n}\n";
        let spliced = crate::platform::linux::nixos::splice_nixos_import(sample_cfg).unwrap();
        assert!(spliced.contains("./koi.nix"));
        let stripped = crate::platform::linux::nixos::strip_nixos_import(&spliced);
        assert!(!stripped.contains("./koi.nix"));
        assert!(stripped.contains("./hardware-configuration.nix"));

        // Bluefin (Fedora Atomic + ostree + SELinux + writable /usr/local) selects linux-immutable.
        let bluefin = select_adapter(&HostProbe {
            distro_id_like: "fedora".to_owned(),
            is_ostree_booted: true,
            usr_is_readonly: true,
            usr_local_writable: true,
            selinux_enforcing: true,
            firewall: LinuxFirewall::Firewalld,
            ca_store: LinuxCaStore::Rhel,
            ..linux_probe("bluefin", "Bluefin 44")
        });
        assert_eq!(bluefin.id(), "linux-immutable");
        assert!(matches!(
            bluefin.machine_binary_path().to_str(),
            Some("/usr/local/bin/koi" | "/var/usrlocal/bin/koi")
        ));
        assert!(bluefin.summary().contains("ostree"));
        assert!(bluefin.summary().contains("SELinux enforcing"));

        // SteamOS reports rw mount flags even with read-only image protection.
        let steamos = select_adapter(&HostProbe {
            usr_is_readonly: false,
            usr_local_writable: true,
            opt_writable: true,
            ..linux_probe("steamos", "SteamOS")
        });
        assert_eq!(steamos.id(), "linux-immutable");
        let plan = steamos.plan_install(InstallScope::Machine, false);
        assert!(
            plan.unit_or_task_preview
                .contains("RequiresMountsFor=/opt/koi/bin")
        );
        assert!(
            !steamos
                .plan_install(InstallScope::User, false)
                .unit_or_task_preview
                .contains("RequiresMountsFor=/opt")
        );
        assert!(matches!(
            steamos.machine_binary_path().to_str(),
            Some("/opt/koi/bin/koi" | "/var/opt/koi/bin/koi")
        ));

        let locked = select_adapter(&HostProbe {
            usr_is_readonly: true,
            usr_local_writable: false,
            opt_writable: false,
            ..linux_probe("custom-atomic", "Custom Atomic")
        });
        assert_eq!(locked.id(), "linux-immutable");
        assert_eq!(
            locked.machine_binary_path(),
            PathBuf::from("/var/lib/koi/bin/koi")
        );

        // Alpine Linux (OpenRC + musl + no systemd) selects linux-openrc.
        let alpine = select_adapter(&HostProbe {
            init_system: LinuxInitSystem::OpenRc,
            has_systemd_resolved: false,
            ..linux_probe("alpine", "Alpine Linux v3.24")
        });
        assert_eq!(alpine.id(), "linux-openrc");
        let alpine_plan = alpine.plan_install(InstallScope::Machine, true);
        assert!(
            alpine_plan
                .unit_or_task_preview
                .contains("#!/sbin/openrc-run")
        );
        assert!(
            alpine_plan
                .unit_or_task_preview
                .contains("supervise-daemon")
        );
        assert!(
            alpine_plan
                .unit_or_task_preview
                .contains("--onboarding relaxed")
        );
    }

    #[test]
    fn parse_os_release_extracts_bluefin_and_debian_fields() {
        let raw = r#"
ID=bluefin
ID_LIKE="fedora"
PRETTY_NAME="Bluefin (Version: 44.20261013)"
"#;
        let (id, like, pretty) = parse_os_release(raw);
        assert_eq!(id, "bluefin");
        assert_eq!(like, "fedora");
        assert_eq!(pretty, "Bluefin (Version: 44.20261013)");
    }

    #[test]
    fn managed_hosts_block_splices_updates_and_strips_cleanly() {
        let existing = "127.0.0.1 localhost\n10.0.0.5 my-nas\n";
        let records = vec![
            (
                "koi.dev-desktop-01.trial.internal".to_owned(),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 37)),
            ),
            (
                "dev-desktop-01.trial.internal".to_owned(),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 37)),
            ),
            (
                "host-01.trial.internal".to_owned(),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 39)),
            ),
        ];

        let first = splice_managed_hosts_block(existing, "trial.internal", &records);
        assert!(first.contains("10.0.0.5 my-nas"));
        assert!(first.contains("# BEGIN KOI-MANAGED (trial.internal)"));
        assert!(first.contains(
            "192.0.2.37 dev-desktop-01.trial.internal koi.dev-desktop-01.trial.internal"
        ));

        let second = splice_managed_hosts_block(&first, "trial.internal", &records);
        assert_eq!(first, second);
        assert_eq!(
            second
                .matches("# BEGIN KOI-MANAGED (trial.internal)")
                .count(),
            1
        );

        let stripped = strip_managed_hosts_block(&second, "trial.internal");
        assert_eq!(stripped, existing);
    }

    #[test]
    fn native_policy_rejects_fallback_and_uses_nrpt_alone() {
        assert_eq!(
            dns_policy(OsDns::Auto, DnsMethod::Nrpt).unwrap(),
            DnsMethod::Nrpt
        );
        assert!(DnsMethod::Nrpt.uses_hosts());
        assert_eq!(
            dns_policy(OsDns::Native, DnsMethod::Nrpt).unwrap(),
            DnsMethod::NrptNative
        );
        assert!(!DnsMethod::NrptNative.uses_hosts());
        for fallback in [DnsMethod::Hosts, DnsMethod::CompetingDns] {
            assert!(dns_policy(OsDns::Native, fallback).is_err());
            assert!(dns_policy(OsDns::Auto, fallback).unwrap().uses_hosts());
        }
    }

    #[test]
    fn nrpt_and_systemd_resolved_renderers_scope_strictly_to_suffix() {
        let nrpt = windows_nrpt_upsert_script(&DnsSuffix::new("home.internal").unwrap());
        assert!(nrpt.contains("-Namespace '.home.internal'"));
        assert!(nrpt.contains("-Comment 'koi-managed:home.internal'"));

        assert!(nrpt.contains("NRPT rule verification failed"));
        assert!(
            common::windows_machine_args("data", &Default::default())
                .join(" ")
                .contains("--dns-bind 127.0.0.1:53 ")
        );
        let resolved = render_systemd_resolved_dropin("home.internal", 5354);
        assert!(resolved.contains("DNS=127.0.0.1:5354"));
        assert!(resolved.contains("Domains=~home.internal"));

        let unit = render_linux_machine_service_unit("/usr/local/bin/koi", "/var/lib/koi", true);
        assert!(unit.contains("--auto-system-trust"));
        assert!(unit.contains("--onboarding relaxed"));
        assert!(unit.contains("--tls-bind 0.0.0.0:443"));
        assert!(unit.contains("--dns-bind 127.0.0.1:5354"));
        assert!(unit.contains("CAP_NET_BIND_SERVICE"));
        for directive in [
            "LimitCORE=0",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelTunables=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            "SystemCallArchitectures=native",
        ] {
            assert!(unit.contains(directive), "missing {directive}");
        }
        let sealed = linux::machine_unit(
            "/usr/local/bin/koi",
            "/var/lib/koi",
            &lifecycle::Options {
                sealed: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(sealed.matches("LimitCORE=0").count(), 1);
        assert_eq!(sealed.matches("NoNewPrivileges=yes").count(), 1);
    }

    #[test]
    fn sanitize_suffix_rejects_shell_injection_characters() {
        assert_eq!(
            sanitize_suffix("Trial.Internal.").unwrap(),
            "trial.internal"
        );
        assert!(sanitize_suffix("home.internal; rm -rf /").is_err());
        assert!(sanitize_suffix("foo'bar").is_err());
        assert!(sanitize_suffix("").is_err());
    }

    #[test]
    fn linux_firewall_and_bridge_classifiers_work() {
        assert_eq!(
            classify_linux_firewall(true, false, true),
            LinuxFirewall::Ufw
        );
        assert_eq!(
            classify_linux_firewall(false, true, true),
            LinuxFirewall::Firewalld
        );
        assert_eq!(
            classify_linux_firewall(false, false, true),
            LinuxFirewall::Nftables
        );
        assert_eq!(
            classify_linux_firewall(false, false, false),
            LinuxFirewall::None
        );
        let nft = render_linux_nftables_rules();
        assert!(nft.contains("443, 5642"));
        assert!(nft.contains("5353"));

        assert!(is_container_bridge_interface("docker0"));
        assert!(is_container_bridge_interface("podman0"));
        assert!(is_container_bridge_interface("cni-podman0"));
        assert!(!is_container_bridge_interface("eth0"));
        assert!(!is_container_bridge_interface("lo"));
    }
}
