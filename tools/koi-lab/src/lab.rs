use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde_json::Value;

use crate::model::{
    output_path, ArtifactIdentity, BuildReport, CleanupDisposition, CleanupPlan, DeployedNode,
    DeploymentManifest, LabConfig, NodeCleanupPlan, NodeSnapshot, NodeSpec, PreflightReport, RunId,
    ServiceSnapshot,
};
use crate::putty::PuttyTransport;

const REQUIRED_LOCAL_TOOLS: &[&str] = &["cross", "docker", "git", "plink", "pscp"];
const REQUIRED_REMOTE_TOOLS: &[&str] = &["sha256sum", "systemctl", "ss", "realpath", "readlink"];
const SCENARIO_REMOTE_TOOLS: &[&str] = &[
    "curl",
    "jq",
    "dig",
    "nc",
    "docker",
    "openssl",
    "python3",
    "setsid",
    "systemd-run",
];
const TEST_PORTS: &[u16] = &[5641, 5642, 5643];
const MAX_CLOCK_SKEW_SECONDS: i64 = 5;

pub struct Lab {
    pub(crate) repo_root: PathBuf,
    config: LabConfig,
    transport: PuttyTransport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeFaultRole {
    Unchanged,
    Stopped,
    Updated,
    Started,
}

impl RuntimeFaultRole {
    pub(crate) const ALL: [Self; 4] =
        [Self::Unchanged, Self::Stopped, Self::Updated, Self::Started];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Stopped => "stopped",
            Self::Updated => "updated",
            Self::Started => "started",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DaemonProfile {
    CapabilityStory,
    RuntimeReconnect,
    WebhookFanout,
}

impl Lab {
    pub fn load(repo_root: &Path, config_path: &Path) -> Result<Self> {
        let repo_root = repo_root
            .canonicalize()
            .with_context(|| format!("could not resolve repo root {}", repo_root.display()))?;
        let config_path = if config_path.is_absolute() {
            config_path.to_path_buf()
        } else {
            repo_root.join(config_path)
        };
        let config = LabConfig::load(&config_path)?;
        let transport = PuttyTransport::from_environment();
        Ok(Self {
            repo_root,
            config,
            transport,
        })
    }

    pub(crate) fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn preflight(&self) -> Result<PreflightReport> {
        let local = self.probe_local(current_epoch()?)?;
        let remotes = self
            .config
            .remotes()
            .map(|node| self.probe_remote(node))
            .collect::<Result<Vec<_>>>()?;
        let deploy_ready = local.deploy_ready && remotes.iter().all(|node| node.deploy_ready);
        let scenario_ready =
            local.scenario_ready && remotes.iter().all(|node| node.scenario_ready) && deploy_ready;
        Ok(PreflightReport {
            schema: 1,
            created_at: Utc::now(),
            git_commit: self.git_commit()?,
            local,
            remotes,
            deploy_ready,
            scenario_ready,
        })
    }

    pub fn write_preflight(&self, report: &PreflightReport) -> Result<PathBuf> {
        let name = format!(
            "preflight-{}.json",
            report.created_at.format("%Y%m%dT%H%M%SZ")
        );
        self.write_json(&output_path(&name), report)
    }

    pub fn build_release(&self) -> Result<BuildReport> {
        let windows_status = Command::new("cargo")
            .current_dir(&self.repo_root)
            .args(["build", "--release", "--locked", "-p", "koi-net"])
            .status()
            .context("failed to start the local Windows release build")?;
        if !windows_status.success() {
            bail!("local Windows release build failed with exit {windows_status}");
        }
        let status = Command::new("cross")
            .current_dir(&self.repo_root)
            .args([
                "build",
                "--release",
                "--locked",
                "--target",
                &self.config.artifact.target,
                "-p",
                &self.config.artifact.package,
            ])
            .status()
            .context("failed to start the local cross build")?;
        if !status.success() {
            bail!("local cross build failed with exit {status}");
        }
        Ok(BuildReport {
            linux: self.artifact_identity(None)?,
            windows: ArtifactIdentity::from_path(&self.repo_root.join("target/release/koi.exe"))?,
        })
    }

    pub fn artifact_identity(&self, override_path: Option<&Path>) -> Result<ArtifactIdentity> {
        let path = override_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.repo_root.join(&self.config.artifact.relative_path));
        ArtifactIdentity::from_path(&path)
    }

    pub fn deploy(&self, artifact_path: Option<&Path>) -> Result<DeploymentManifest> {
        self.deploy_with_run_id(artifact_path, RunId::generate())
    }

    pub(crate) fn deploy_with_run_id(
        &self,
        artifact_path: Option<&Path>,
        run_id: RunId,
    ) -> Result<DeploymentManifest> {
        let preflight = self.preflight()?;
        if !preflight.deploy_ready {
            bail!("deployment refused: preflight has deployment blockers");
        }
        let artifact = self.artifact_identity(artifact_path)?;
        let remotes: Vec<&NodeSpec> = self.config.remotes().collect();
        let mut acquired: Vec<&NodeSpec> = Vec::new();

        for node in &remotes {
            if let Err(error) = self.acquire_lock(node, &run_id) {
                self.rollback_partial(&acquired, &run_id);
                return Err(error).with_context(|| format!("could not lock node {}", node.id()));
            }
            acquired.push(node);
        }

        let deployed = self.deploy_locked(&remotes, &run_id, &artifact);
        let nodes = match deployed {
            Ok(nodes) => nodes,
            Err(error) => {
                self.rollback_partial(&acquired, &run_id);
                return Err(error).context("deployment rolled back after a node failed");
            }
        };

        let manifest = DeploymentManifest {
            schema: 1,
            run_id: run_id.clone(),
            created_at: Utc::now(),
            git_commit: self.git_commit()?,
            artifact,
            nodes,
        };
        let path = output_path(run_id.as_str()).join("manifest.json");
        self.write_json(&path, &manifest)?;
        Ok(manifest)
    }

    pub fn cleanup_plan(&self, run_id: &RunId) -> Result<CleanupPlan> {
        let nodes = self
            .config
            .remotes()
            .map(|node| self.node_cleanup_plan(node, run_id))
            .collect::<Result<Vec<_>>>()?;
        Ok(CleanupPlan {
            run_id: run_id.clone(),
            nodes,
        })
    }

    pub fn cleanup(&self, run_id: &RunId) -> Result<CleanupPlan> {
        let before = self.cleanup_plan(run_id)?;
        self.validate_local_run_state(run_id)?;
        if before
            .nodes
            .iter()
            .any(|node| node.disposition == CleanupDisposition::Conflict)
        {
            bail!("cleanup refused: at least one node has foreign or inconsistent run state");
        }
        self.cleanup_local_run_state(run_id)?;
        for (node, plan) in self.config.remotes().zip(&before.nodes) {
            if plan.disposition == CleanupDisposition::Owned {
                self.cleanup_node(node, run_id)?;
            }
        }
        let after = self.cleanup_plan(run_id)?;
        if after
            .nodes
            .iter()
            .any(|node| node.disposition != CleanupDisposition::Absent)
        {
            bail!("cleanup verification failed: run state remains on at least one node");
        }
        Ok(after)
    }

    fn probe_local(&self, now_epoch: i64) -> Result<NodeSnapshot> {
        let node = self.config.local()?;
        let local_ports = node.lab_ports()?.all();
        let observed_hostname = command_stdout("hostname", &[])?;
        let mut tools = BTreeMap::new();
        for tool in REQUIRED_LOCAL_TOOLS {
            tools.insert((*tool).to_owned(), command_exists(tool));
        }
        let mut blockers = Vec::new();
        if !observed_hostname.eq_ignore_ascii_case(node.hostname()) {
            blockers.push(format!(
                "hostname mismatch: expected {}, observed {observed_hostname}",
                node.hostname()
            ));
        }
        for (tool, present) in &tools {
            if !present {
                blockers.push(format!("required local tool {tool} is missing"));
            }
        }

        let sockets = command_stdout("netstat", &["-ano", "-p", "tcp"])
            .unwrap_or_default()
            .lines()
            .filter(|line| {
                line.contains("LISTENING")
                    && TEST_PORTS
                        .iter()
                        .chain(local_ports.iter())
                        .any(|port| line.contains(&format!(":{port}")))
            })
            .map(str::trim)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut services = BTreeMap::new();
        let koi_service = Command::new("sc.exe").args(["query", "koi"]).output();
        if let Ok(output) = koi_service {
            let text = String::from_utf8_lossy(&output.stdout);
            services.insert(
                "koi".to_owned(),
                ServiceSnapshot {
                    active: if text.contains("RUNNING") {
                        "active".to_owned()
                    } else if output.status.success() {
                        "inactive".to_owned()
                    } else {
                        "not-found".to_owned()
                    },
                    enabled: "unknown".to_owned(),
                    exec_start: None,
                },
            );
        }
        let scenario_ready = blockers.is_empty()
            && sockets.is_empty()
            && services.values().all(|service| service.active != "active");
        let warnings = if sockets.is_empty() {
            Vec::new()
        } else {
            vec!["one or more Koi test ports are already in use locally".to_owned()]
        };
        let artifact = self.artifact_identity(None).ok();
        Ok(NodeSnapshot {
            id: node.id().to_owned(),
            expected_hostname: node.hostname().to_owned(),
            observed_hostname,
            address: node.address().to_owned(),
            operating_system: "windows".to_owned(),
            architecture: std::env::consts::ARCH.to_owned(),
            catalog_roles: match node {
                NodeSpec::LocalWindows { roles, .. } | NodeSpec::PuttyLinux { roles, .. } => {
                    roles.clone()
                }
            },
            catalog_mutations: match node {
                NodeSpec::LocalWindows { mutations, .. }
                | NodeSpec::PuttyLinux { mutations, .. } => mutations.clone(),
            },
            catalog_privilege: node.privilege().to_owned(),
            utc_epoch: now_epoch,
            clock_skew_seconds: 0,
            clock_probe_span_seconds: 0,
            sudo_non_interactive: false,
            tools,
            services,
            listening_sockets: sockets,
            remote_root_present: true,
            existing_artifact_sha256: artifact.as_ref().map(|item| item.sha256.clone()),
            existing_artifact_version: None,
            deploy_ready: blockers.is_empty(),
            scenario_ready,
            blockers,
            warnings,
        })
    }

    pub(crate) fn remote_by_id(&self, id: &str) -> Result<&NodeSpec> {
        crate::planner::machine_by_id(&self.config, id)
            .ok_or_else(|| anyhow::anyhow!("no machine {id:?} in the lab catalog"))
    }

    /// The loaded machine catalog (planner + reporting consumers).
    pub fn config(&self) -> &LabConfig {
        &self.config
    }

    pub(crate) fn node_url(&self, node: &NodeSpec) -> Result<String> {
        Ok(format!(
            "http://{}:{}",
            node.address(),
            node.lab_ports()?.http
        ))
    }

    pub(crate) fn start_story_daemon(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        self.launch_run_daemon(node, run_id, false, DaemonProfile::CapabilityStory)
    }

    /// Stop the node's standing koi service for lanes that need exclusive
    /// runtime watching: a root standing daemon shares the Docker socket with
    /// the run daemon and derives the same labeled services, racing it for
    /// derived proxy ports. Requires the node to grant systemd mutations;
    /// paired with `start_standing_service` in the lane's cleanup.
    pub(crate) fn stop_standing_service(&self, node: &NodeSpec) -> Result<()> {
        if !node.allows_mutation("systemd") {
            bail!(
                "{} does not grant systemd mutations; cannot isolate the run from the standing service",
                node.id()
            );
        }
        self.transport
            .run_checked(node, "sudo -n systemctl stop koi")?;
        Ok(())
    }

    pub(crate) fn start_standing_service(&self, node: &NodeSpec) -> Result<()> {
        if !node.allows_mutation("systemd") {
            bail!(
                "{} does not grant systemd mutations; cannot restore the standing service",
                node.id()
            );
        }
        self.transport
            .run_checked(node, "sudo -n systemctl start koi")?;
        Ok(())
    }

    pub(crate) fn start_runtime_reconnect_daemon(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
    ) -> Result<()> {
        self.launch_run_daemon(node, run_id, false, DaemonProfile::RuntimeReconnect)
    }

    pub(crate) fn start_webhook_fanout_daemon(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
    ) -> Result<()> {
        self.launch_run_daemon(node, run_id, false, DaemonProfile::WebhookFanout)
    }

    pub(crate) fn restart_story_daemon(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        self.stop_run_daemon(node, run_id)?;
        self.launch_run_daemon(node, run_id, true, DaemonProfile::CapabilityStory)
    }

    pub(crate) fn stop_story_daemon(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        self.stop_run_daemon(node, run_id)
    }

    fn launch_run_daemon(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
        preserve_state: bool,
        profile: DaemonProfile,
    ) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let ports = node.lab_ports()?;
        let http_port = ports.http;
        let peer_port = ports.peer;
        let acme_port = ports.acme;
        let proxy_port = ports.proxy;
        let dns_port = ports.dns;
        let fixture_port = ports.fixture;
        let prepare = if preserve_state {
            format!(
                "test -d {run_dir}/data || guard \"no data dir to preserve under {run_dir}\"; mkdir -p {run_dir}/runtime; rm -f {run_dir}/runtime/koi.endpoint"
            )
        } else {
            format!(
                "test ! -e {run_dir}/data || guard \"stale data dir under {run_dir}\"; test ! -e {run_dir}/runtime || guard \"stale runtime dir under {run_dir}\"; mkdir {run_dir}/data {run_dir}/runtime"
            )
        };
        let profile_args = match profile {
            DaemonProfile::CapabilityStory | DaemonProfile::RuntimeReconnect => format!(
                "--dns-port {dns_port} --dns-public --announce-http --runtime docker"
            ),
            DaemonProfile::WebhookFanout => format!(
                "--dns-port {dns_port} --dns-public --announce-http --webhooks {run_dir}/webhooks.json"
            ),
        };
        // A preserve-state restart keeps the lane's CONTAINERs and fixture
        // alive across the daemon restart — their published/fixture ports are
        // legitimately held by those processes, so only the daemon's own
        // listeners are guarded. Fresh starts guard the full port set.
        let guarded_ports = match (profile, preserve_state) {
            (_, true) => {
                format!("{http_port}|{peer_port}|{acme_port}|{proxy_port}|{dns_port}")
            }
            (DaemonProfile::CapabilityStory, false)
            | (DaemonProfile::RuntimeReconnect, false)
            | (DaemonProfile::WebhookFanout, false) => format!(
                "{http_port}|{peer_port}|{acme_port}|{proxy_port}|{dns_port}|{fixture_port}|{}",
                ports.container
            ),
        };
        let runtime_env = match profile {
            DaemonProfile::RuntimeReconnect => {
                format!(
                    " DOCKER_HOST=unix://{run_dir}/docker-proxy.sock KOI_SCOPE={}",
                    run_id.as_str()
                )
            }
            DaemonProfile::CapabilityStory | DaemonProfile::WebhookFanout => String::new(),
        };
        // Guards fail loud (RL-16): a bare `test` under `set -eu` kills the
        // script silently and the transport error arrives with empty stderr,
        // which cost the first W12 physical run its retained evidence. Exit 71
        // marks a guard refusal; the message names the exact refusal.
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab daemon-launch guard failed on {node_id}: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {run_id_str} || guard \"lab lock held by '$lock_owner', expected {run_id_str}\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {run_id_str} || guard \"run dir owned by '$run_owner', expected {run_id_str}\"; test ! -e {run_dir}/daemon.pid || guard \"stale daemon.pid under {run_dir}\"; i=0; while ss -H -lntup | grep -Eq ':({guarded_ports}) ' && test \"$i\" -lt 24; do sleep .5; i=$((i+1)); done; if ss -H -lntup | grep -Eq ':({guarded_ports}) '; then guard \"guarded ports busy after 12s: {guarded_ports}\"; fi; {prepare}; setsid -f sh -c 'echo $$ > {run_dir}/daemon.pid; exec env KOI_DATA_DIR={run_dir}/data KOI_DNS_ZONE=internal XDG_RUNTIME_DIR={run_dir}/runtime KOI_NO_CREDENTIAL_STORE=1{runtime_env} {run_dir}/koi --daemon --port {http_port} --http-bind 0.0.0.0 {profile_args} >>{run_dir}/daemon.log 2>&1'",
            node_id = node.id(),
            run_id_str = run_id.as_str(),
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn stop_run_daemon(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test -f {run_dir}/daemon.pid; pid=$(cat {run_dir}/daemon.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; kill -0 \"$pid\"; exe=$(readlink -f /proc/\"$pid\"/exe); test \"$exe\" = {run_dir}/koi; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 100; do sleep .1; i=$((i+1)); done; ! kill -0 \"$pid\" 2>/dev/null; rm -f {run_dir}/daemon.pid",
            run_id.as_str(),
            run_id.as_str()
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn start_story_fixture(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let port = node.lab_ports()?.fixture;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab story-fixture guard failed on {node_id}: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {run_id_str} || guard \"lab lock held by '$lock_owner', expected {run_id_str}\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {run_id_str} || guard \"run dir owned by '$run_owner', expected {run_id_str}\"; test ! -e {run_dir}/fixture.pid || guard \"stale fixture.pid under {run_dir}\"; if ss -H -lnt | grep -Eq ':{port} '; then guard \"fixture port {port} busy\"; fi; nc_exe=$(realpath \"$(command -v nc)\"); printf '%s' \"$nc_exe\" > {run_dir}/fixture.exe; setsid -f sh -c 'echo $$ > {run_dir}/fixture.pid; exec nc -lk 127.0.0.1 {port} >>{run_dir}/fixture.log 2>&1'; i=0; while ! ss -H -lnt | grep -Eq ':{port} ' && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; ss -H -lnt | grep -Eq ':{port} '",
            node_id = node.id(),
            run_id_str = run_id.as_str(),
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn stop_story_fixture(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab story-fixture stop guard failed on {node_id}: $1\" >&2; exit 71; }}; test -f {run_dir}/fixture.pid || guard \"no fixture.pid under {run_dir}\"; pid=$(cat {run_dir}/fixture.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; expected=$(cat {run_dir}/fixture.exe); test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$expected\" || guard \"fixture pid $pid is not the run-owned executable\"; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; ! kill -0 \"$pid\" 2>/dev/null || guard \"fixture pid $pid survived SIGTERM\"; rm -f {run_dir}/fixture.pid",
            node_id = node.id(),
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }
    /// Cross-host variant of the story fixture: binds 0.0.0.0 instead of
    /// loopback so a peer daemon's health checker can reach it over the LAN
    /// (W9's whole point). Same owner-checked, pid-file discipline.
    pub(crate) fn start_cross_host_fixture(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let port = node.lab_ports()?.fixture;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab cross-host-fixture guard failed on {node_id}: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {run_id_str} || guard \"lab lock held by '$lock_owner', expected {run_id_str}\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {run_id_str} || guard \"run dir owned by '$run_owner', expected {run_id_str}\"; test ! -e {run_dir}/fixture.pid || guard \"stale fixture.pid under {run_dir}\"; if ss -H -lnt | grep -Eq ':{port} '; then guard \"fixture port {port} busy\"; fi; nc_exe=$(realpath \"$(command -v nc)\"); printf '%s' \"$nc_exe\" > {run_dir}/fixture.exe; setsid -f sh -c 'echo $$ > {run_dir}/fixture.pid; exec nc -lk 0.0.0.0 {port} >>{run_dir}/fixture.log 2>&1'; i=0; while ! ss -H -lnt | grep -Eq ':{port} ' && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; ss -H -lnt | grep -Eq ':{port} '",
            node_id = node.id(),
            run_id_str = run_id.as_str(),
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn start_story_dns_blocker(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let port = node.lab_ports()?.dns;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab dns-blocker guard failed on {node_id}: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {run_id_str} || guard \"lab lock held by '$lock_owner', expected {run_id_str}\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {run_id_str} || guard \"run dir owned by '$run_owner', expected {run_id_str}\"; test ! -e {run_dir}/dns-blocker.pid || guard \"stale dns-blocker.pid under {run_dir}\"; i=0; while ss -H -lnu | grep -Eq ':{port} ' && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; if ss -H -lnu | grep -Eq ':{port} '; then guard \"dns port {port} still held after grace\"; fi; nc_exe=$(realpath \"$(command -v nc)\"); printf '%s' \"$nc_exe\" > {run_dir}/dns-blocker.exe; setsid -f sh -c 'echo $$ > {run_dir}/dns-blocker.pid; exec nc -u -lk 0.0.0.0 {port} >>{run_dir}/dns-blocker.log 2>&1'; i=0; while ! ss -H -lnu | grep -Eq ':{port} ' && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; ss -H -lnu | grep -Eq ':{port} '",
            node_id = node.id(),
            run_id_str = run_id.as_str(),
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn stop_story_dns_blocker(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let port = node.lab_ports()?.dns;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab dns-blocker stop guard failed on {node_id}: $1\" >&2; exit 71; }}; test -f {run_dir}/dns-blocker.pid || guard \"no dns-blocker.pid under {run_dir}\"; pid=$(cat {run_dir}/dns-blocker.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; expected=$(cat {run_dir}/dns-blocker.exe); test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$expected\" || guard \"dns-blocker pid $pid is not the run-owned executable\"; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; ! kill -0 \"$pid\" 2>/dev/null || guard \"dns-blocker pid $pid survived SIGTERM\"; i=0; while ss -H -lnu | grep -Eq ':{port} ' && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; rm -f {run_dir}/dns-blocker.pid",
            node_id = node.id(),
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn stage_runtime_proxy(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let remote_script = format!("{run_dir}/docker_socket_proxy.py");
        let local_script = self
            .repo_root
            .join("tools/koi-lab/fixtures/docker_socket_proxy.py");
        self.transport.run_checked(
            node,
            &format!(
                "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test ! -e {remote_script}; test ! -e {run_dir}/docker-proxy.exe",
                run_id.as_str(),
                run_id.as_str()
            ),
        )?;
        self.transport
            .copy_to(node, &local_script, &remote_script)?;
        self.transport.run_checked(
            node,
            &format!(
                "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; chmod 700 {remote_script}; python=$(realpath \"$(command -v python3)\"); test -x \"$python\"; printf '%s' \"$python\" > {run_dir}/docker-proxy.exe",
                run_id.as_str(),
                run_id.as_str()
            ),
        )?;
        Ok(())
    }

    pub(crate) fn start_runtime_proxy(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test -x {run_dir}/docker_socket_proxy.py; test -f {run_dir}/docker-proxy.exe; test ! -e {run_dir}/docker-proxy.pid; test ! -e {run_dir}/docker-proxy.sock; setsid -f sh -c 'echo $$ > {run_dir}/docker-proxy.pid; exec \"$(cat {run_dir}/docker-proxy.exe)\" {run_dir}/docker_socket_proxy.py --listen {run_dir}/docker-proxy.sock --upstream /var/run/docker.sock >>{run_dir}/docker-proxy.log 2>&1'; i=0; while ! test -S {run_dir}/docker-proxy.sock && test \"$i\" -lt 100; do sleep .1; i=$((i+1)); done; test -S {run_dir}/docker-proxy.sock; test \"$(stat -c %a {run_dir}/docker-proxy.sock)\" = 600; pid=$(cat {run_dir}/docker-proxy.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$(cat {run_dir}/docker-proxy.exe)\"; tr '\\000' ' ' </proc/\"$pid\"/cmdline | grep -F -- '{run_dir}/docker_socket_proxy.py --listen {run_dir}/docker-proxy.sock --upstream /var/run/docker.sock' >/dev/null",
            run_id.as_str(),
            run_id.as_str()
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn stop_runtime_proxy(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        self.transport
            .run_checked(node, &runtime_proxy_stop_script(node, run_id, true)?)?;
        Ok(())
    }

    /// Stage the webhook sink manifest onto the primary's run directory. The
    /// secret travels inside the file (never in a remote command line).
    pub(crate) fn stage_webhook_manifest(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
        url: &str,
        secret: &str,
    ) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let local = output_path(run_id.as_str()).join("webhooks.json");
        std::fs::create_dir_all(output_path(run_id.as_str()))?;
        std::fs::write(
            &local,
            serde_json::to_string_pretty(&serde_json::json!([{
                "url": url,
                "secret": secret,
                "enabled": true,
            }]))?,
        )?;
        self.transport.run_checked(
            node,
            &format!(
                "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test ! -e {run_dir}/webhooks.json",
                run_id.as_str(),
                run_id.as_str()
            ),
        )?;
        self.transport
            .copy_to(node, &local, &format!("{run_dir}/webhooks.json"))?;
        Ok(())
    }

    /// Stage the Python sink fixture onto the sink node's run directory.
    pub(crate) fn stage_webhook_sink(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let remote_script = format!("{run_dir}/webhook_sink.py");
        let local_script = self
            .repo_root
            .join("tools/koi-lab/fixtures/webhook_sink.py");
        self.transport.run_checked(
            node,
            &format!(
                "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test ! -e {remote_script}; test ! -e {run_dir}/sink.exe",
                run_id.as_str(),
                run_id.as_str()
            ),
        )?;
        self.transport
            .copy_to(node, &local_script, &remote_script)?;
        self.transport.run_checked(
            node,
            &format!(
                "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; chmod 700 {remote_script}; python=$(realpath \"$(command -v python3)\"); test -x \"$python\"; printf '%s' \"$python\" > {run_dir}/sink.exe",
                run_id.as_str(),
                run_id.as_str()
            ),
        )?;
        Ok(())
    }

    /// Start the sink on the fixture port (all interfaces — deliveries arrive
    /// from the primary over the real LAN). The HMAC secret is passed through
    /// the process environment only.
    pub(crate) fn start_webhook_sink(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
        secret: &str,
    ) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let port = node.lab_ports()?.fixture;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test -x {run_dir}/webhook_sink.py; test -f {run_dir}/sink.exe; test ! -e {run_dir}/sink.pid; ! ss -H -lnt | grep -Eq ':{port} '; setsid -f sh -c 'echo $$ > {run_dir}/sink.pid; exec env KOI_SINK_SECRET={} \"$(cat {run_dir}/sink.exe)\" {run_dir}/webhook_sink.py --port {port} --out {run_dir}/deliveries.jsonl >>{run_dir}/sink.log 2>&1'; i=0; while ! ss -H -lnt | grep -Eq ':{port} ' && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; ss -H -lnt | grep -Eq ':{port} '; pid=$(cat {run_dir}/sink.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$(cat {run_dir}/sink.exe)\"",
            run_id.as_str(),
            run_id.as_str(),
            secret
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    /// Stop a run-owned daemon that may have already exited: kill it when the
    /// recorded PID is alive, remove only its own stale PID marker when dead.
    pub(crate) fn stop_webhook_daemon(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; if test ! -f {run_dir}/daemon.pid; then exit 0; fi; pid=$(cat {run_dir}/daemon.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; if kill -0 \"$pid\" 2>/dev/null; then exe=$(readlink -f /proc/\"$pid\"/exe); test \"$exe\" = {run_dir}/koi; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 100; do sleep .1; i=$((i+1)); done; fi; rm -f {run_dir}/daemon.pid",
            run_id.as_str(),
            run_id.as_str()
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn stop_webhook_sink(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; if test ! -f {run_dir}/sink.pid; then exit 0; fi; pid=$(cat {run_dir}/sink.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; exe=$(readlink -f /proc/\"$pid\"/exe); test \"$exe\" = \"$(cat {run_dir}/sink.exe)\"; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 100; do sleep .1; i=$((i+1)); done; rm -f {run_dir}/sink.pid",
            run_id.as_str(),
            run_id.as_str()
        );
        self.transport.run_checked(node, &command)?;
        Ok(())
    }

    pub(crate) fn remove_webhook_sink_files(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        self.transport.run_checked(
            node,
            &format!(
                "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test ! -e {run_dir}/sink.pid; rm -f {run_dir}/sink.log {run_dir}/sink.exe {run_dir}/webhook_sink.py {run_dir}/deliveries.jsonl {run_dir}/webhooks.json",
                run_id.as_str(),
                run_id.as_str()
            ),
        )?;
        Ok(())
    }

    pub(crate) fn remove_runtime_proxy_files(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        self.transport.run_checked(
            node,
            &format!(
                "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test ! -e {run_dir}/docker-proxy.pid; test ! -e {run_dir}/docker-proxy.sock; rm -f {run_dir}/docker-proxy.log {run_dir}/docker-proxy.exe {run_dir}/docker_socket_proxy.py",
                run_id.as_str(),
                run_id.as_str()
            ),
        )?;
        Ok(())
    }

    pub(crate) fn start_runtime_fault_container(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
        role: RuntimeFaultRole,
    ) -> Result<String> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let image_ref = story_image_ref(run_id);
        let container_name = runtime_fault_container_name(run_id, role);
        let marker = runtime_fault_container_marker(&run_dir, role);
        let common_labels = format!(
            "--label org.sylin.koi.lab.owner=koi-lab --label org.sylin.koi.lab.run={} --label org.sylin.koi.lab.role={}",
            run_id.as_str(),
            role.as_str()
        );
        let ports = node.lab_ports()?;
        let managed = if role == RuntimeFaultRole::Unchanged {
            format!(
                "--label koi.enable=true --label koi.scope={} --label koi.name=koi-reconnect-{} --label koi.type=_http._tcp --label koi.dns.name=reconnect-{} --label koi.health.path=/healthz --label koi.health.kind=http --label koi.health.interval=1 --label koi.health.timeout=1 --label koi.proxy.port={} --label koi.proxy.remote=true --label koi.txt.run={} --publish {}:{}:5641",
                run_id.as_str(),
                runtime_fault_suffix(run_id),
                runtime_fault_suffix(run_id),
                ports.proxy,
                run_id.as_str(),
                node.address(),
                ports.container
            )
        } else {
            "--label koi.enable=false".to_owned()
        };
        let readiness = if role == RuntimeFaultRole::Unchanged {
            format!(
                "i=0; while ! curl --silent --fail --max-time 1 http://{}:{}/healthz >/dev/null && test \"$i\" -lt 100; do sleep .1; i=$((i+1)); done; curl --silent --fail --max-time 2 http://{}:{}/healthz >/dev/null;",
                node.address(),
                ports.container,
                node.address(),
                ports.container
            )
        } else {
            "test \"$(docker container inspect \"$cid\" | jq -r '.[0].State.Running')\" = true;"
                .to_owned()
        };
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test \"$(cat {run_dir}/image.ref)\" = {image_ref}; test ! -e {marker}; ! docker container inspect {container_name} >/dev/null 2>&1; cid=$(docker create --name {container_name} {common_labels} {managed} {image_ref} --daemon --port 5641 --http-bind 0.0.0.0 --no-ipc --no-mdns --no-dns --no-health --no-proxy --no-udp --no-runtime --no-mcp-http); case \"$cid\" in ''|*[!0-9a-f]*) exit 76;; esac; printf '%s' \"$cid\" > {marker}; docker start \"$cid\" >/dev/null; {readiness} printf '%s' \"$cid\"",
            run_id.as_str(),
            run_id.as_str()
        );
        Ok(self
            .transport
            .run_checked(node, &command)?
            .trim()
            .to_owned())
    }

    pub(crate) fn stop_runtime_fault_container(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
        role: RuntimeFaultRole,
    ) -> Result<()> {
        self.transport.run_checked(
            node,
            &runtime_fault_container_remove_script(node, run_id, role, true)?,
        )?;
        Ok(())
    }

    pub(crate) fn connect_runtime_fault_network(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
        role: RuntimeFaultRole,
    ) -> Result<String> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let marker = runtime_fault_container_marker(&run_dir, role);
        let network_name = runtime_fault_network_name(run_id);
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test -f {marker}; test ! -e {run_dir}/runtime-fault-network.id; ! docker network inspect {network_name} >/dev/null 2>&1; nid=$(docker network create --label org.sylin.koi.lab.owner=koi-lab --label org.sylin.koi.lab.run={} {network_name}); case \"$nid\" in ''|*[!0-9a-f]*) exit 76;; esac; printf '%s' \"$nid\" > {run_dir}/runtime-fault-network.id; docker network connect {network_name} \"$(cat {marker})\"; printf '%s' \"$nid\"",
            run_id.as_str(),
            run_id.as_str(),
            run_id.as_str()
        );
        Ok(self
            .transport
            .run_checked(node, &command)?
            .trim()
            .to_owned())
    }

    pub(crate) fn remove_runtime_fault_network(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
    ) -> Result<()> {
        self.transport
            .run_checked(node, &runtime_fault_network_remove_script(node, run_id)?)?;
        Ok(())
    }

    pub(crate) fn stage_story_container_image(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
    ) -> Result<()> {
        let local_root = self.repo_root.join(output_path(run_id.as_str()));
        fs::create_dir_all(&local_root).with_context(|| {
            format!(
                "could not create story output directory {}",
                local_root.display()
            )
        })?;
        let context_dir = local_root.join("story-image-context");
        let archive = local_root.join("story-image.tar");
        if context_dir.exists() || archive.exists() {
            bail!("story image staging paths already exist for {run_id:?}");
        }
        fs::create_dir(&context_dir)
            .with_context(|| format!("could not create image context {}", context_dir.display()))?;

        let image_ref = story_image_ref(run_id);
        let remote_run_dir = node.run_dir(run_id)?;
        let remote_archive = format!("{remote_run_dir}/story-image.tar");
        let local_binary = context_dir.join("koi");
        let dockerfile = context_dir.join("Dockerfile");
        let mut local_image_created = false;

        let result = (|| -> Result<()> {
            let inspect = Command::new("docker")
                .args(["image", "inspect", &image_ref])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .context("failed to inspect the local story image tag")?;
            if inspect.success() {
                bail!("local story image tag already exists: {image_ref}");
            }

            self.transport
                .copy_from(node, &format!("{remote_run_dir}/koi"), &local_binary)?;
            let copied = ArtifactIdentity::from_path(&local_binary)?;
            let expected =
                self.remote_line(node, &format!("cat {remote_run_dir}/artifact.sha256"))?;
            if copied.sha256 != expected {
                bail!(
                    "copied container fixture binary has SHA-256 {}, expected {expected}",
                    copied.sha256
                );
            }

            fs::write(
                &dockerfile,
                format!(
                    "FROM scratch\nCOPY koi /koi\nLABEL org.sylin.koi.lab.run=\"{}\"\nENTRYPOINT [\"/koi\"]\n",
                    run_id.as_str()
                ),
            )
            .with_context(|| format!("could not write {}", dockerfile.display()))?;

            let build = Command::new("docker")
                .args([
                    "build",
                    "--network=none",
                    "--platform=linux/amd64",
                    "--tag",
                    &image_ref,
                ])
                .arg(&context_dir)
                .status()
                .context("failed to start the local story image build")?;
            if !build.success() {
                bail!("local story image build failed with exit {build}");
            }
            local_image_created = true;

            let save = Command::new("docker")
                .args(["image", "save", "--output"])
                .arg(&archive)
                .arg(&image_ref)
                .status()
                .context("failed to start the local story image save")?;
            if !save.success() {
                bail!("local story image save failed with exit {save}");
            }
            self.transport.copy_to(node, &archive, &remote_archive)?;

            let lock_dir = node.lock_dir()?;
            let command = format!(
                "set -eu; guard() {{ echo \"koi-lab story-image load guard failed on {node_id}: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {run_id} || guard \"lab lock held by '$lock_owner', expected {run_id}\"; run_owner=$(cat {remote_run_dir}/owner 2>/dev/null) || guard \"run owner file {remote_run_dir}/owner is missing\"; test \"$run_owner\" = {run_id} || guard \"run dir owned by '$run_owner', expected {run_id}\"; test -f {remote_archive} || guard \"story archive {remote_archive} is missing\"; test ! -e {remote_run_dir}/image.ref || guard \"stale image.ref under {remote_run_dir}\"; test ! -e {remote_run_dir}/image.id || guard \"stale image.id under {remote_run_dir}\"; if docker image inspect {image_ref} >/dev/null 2>&1; then guard \"story image {image_ref} already loaded\"; fi; printf '%s' {image_ref} > {remote_run_dir}/image.ref; docker image load --input {remote_archive} >/dev/null; test \"$(docker image inspect {image_ref} | jq -r '.[0].Config.Labels[\"org.sylin.koi.lab.run\"]')\" = {run_id} || guard \"loaded image lacks the run label\"; docker image inspect {image_ref} | jq -r '.[0].Id' > {remote_run_dir}/image.id; rm -f {remote_archive}",
                node_id = node.id(),
                run_id = run_id.as_str(),
            );
            self.transport.run_checked(node, &command)?;
            Ok(())
        })();

        let mut cleanup_failures = Vec::new();
        if local_image_created {
            match Command::new("docker")
                .args(["image", "rm", &image_ref])
                .status()
            {
                Ok(status) if status.success() => {}
                Ok(status) => cleanup_failures.push(format!(
                    "local image tag {image_ref} removal exited {status}"
                )),
                Err(error) => cleanup_failures.push(format!(
                    "could not start local image tag {image_ref} removal: {error}"
                )),
            }
        }
        if archive.exists() {
            if let Err(error) = fs::remove_file(&archive) {
                cleanup_failures.push(format!("could not remove {}: {error}", archive.display()));
            }
        }
        if context_dir.exists() {
            if let Err(error) = fs::remove_dir_all(&context_dir) {
                cleanup_failures.push(format!(
                    "could not remove {}: {error}",
                    context_dir.display()
                ));
            }
        }

        match (result, cleanup_failures.is_empty()) {
            (Ok(()), true) => Ok(()),
            (Err(error), true) => Err(error),
            (Ok(()), false) => bail!("{}", cleanup_failures.join("; ")),
            (Err(error), false) => Err(error).context(cleanup_failures.join("; ")),
        }
    }

    pub(crate) fn start_story_container(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
        service_name: &str,
        dns_name: &str,
    ) -> Result<String> {
        let run_dir = node.run_dir(run_id)?;
        let lock_dir = node.lock_dir()?;
        let ports = node.lab_ports()?;
        let image_ref = story_image_ref(run_id);
        let container_name = story_container_name(run_id);
        let command = format!(
            "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; test \"$(cat {run_dir}/image.ref)\" = {image_ref}; test ! -e {run_dir}/container.id; ! docker container inspect {container_name} >/dev/null 2>&1; ! ss -H -lnt | grep -Eq ':{} '; cid=$(docker create --name {container_name} --label org.sylin.koi.lab.owner=koi-lab --label org.sylin.koi.lab.run={} --label koi.enable=true --label koi.name={service_name} --label koi.type=_http._tcp --label koi.dns.name={dns_name} --label koi.health.path=/healthz --label koi.health.kind=http --label koi.health.interval=1 --label koi.health.timeout=1 --label koi.proxy.port={} --label koi.proxy.remote=true --label koi.txt.run={} --publish {}:{}:5641 {image_ref} --daemon --port 5641 --http-bind 0.0.0.0 --no-ipc --no-mdns --no-dns --no-health --no-proxy --no-udp --no-runtime --no-mcp-http); case \"$cid\" in ''|*[!0-9a-f]*) exit 76;; esac; printf '%s' \"$cid\" > {run_dir}/container.id; docker start \"$cid\" >/dev/null; i=0; while ! curl --silent --fail --max-time 1 http://{}:{}/healthz >/dev/null && test \"$i\" -lt 100; do sleep .1; i=$((i+1)); done; curl --silent --fail --max-time 2 http://{}:{}/healthz >/dev/null; printf '%s' \"$cid\"",
            run_id.as_str(),
            run_id.as_str(),
            ports.container,
            run_id.as_str(),
            ports.proxy,
            run_id.as_str(),
            node.address(),
            ports.container,
            node.address(),
            ports.container,
            node.address(),
            ports.container,
        );
        Ok(self
            .transport
            .run_checked(node, &command)?
            .trim()
            .to_owned())
    }

    pub(crate) fn stop_story_container(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        self.transport
            .run_checked(node, &story_container_remove_script(node, run_id, true)?)?;
        Ok(())
    }

    pub(crate) fn cleanup_story_container(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        self.transport
            .run_checked(node, &story_container_remove_script(node, run_id, false)?)?;
        Ok(())
    }

    pub(crate) fn remove_story_container_image(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
    ) -> Result<()> {
        self.transport
            .run_checked(node, &story_image_remove_script(node, run_id, true)?)?;
        Ok(())
    }

    pub(crate) fn cleanup_story_container_image(
        &self,
        node: &NodeSpec,
        run_id: &RunId,
    ) -> Result<()> {
        self.transport
            .run_checked(node, &story_image_remove_script(node, run_id, false)?)?;
        Ok(())
    }

    pub(crate) fn run_remote(
        &self,
        node: &NodeSpec,
        command: &str,
    ) -> Result<std::process::Output> {
        self.transport.run(node, command)
    }

    pub(crate) fn run_remote_checked(&self, node: &NodeSpec, command: &str) -> Result<String> {
        self.transport.run_checked(node, command)
    }

    pub(crate) fn daemon_token(&self, node: &NodeSpec, run_id: &RunId) -> Result<String> {
        let run_dir = node.run_dir(run_id)?;
        for _ in 0..50 {
            let token = self.remote_line(
                node,
                &format!(
                    "test -f {run_dir}/runtime/koi.endpoint && sed -n '2s/^dat://p' {run_dir}/runtime/koi.endpoint || true"
                ),
            )?;
            if !token.is_empty() {
                return Ok(token);
            }
            thread::sleep(Duration::from_millis(100));
        }
        bail!("node {} did not produce a daemon token", node.id())
    }

    fn validate_local_run_state(&self, run_id: &RunId) -> Result<()> {
        let member_root = self.windows_member_dir(run_id);
        if member_root.exists() {
            if !member_root.is_dir() {
                bail!(
                    "local cleanup refused: {} is not a directory",
                    member_root.display()
                );
            }
            let owner = fs::read_to_string(member_root.join("owner")).with_context(|| {
                format!(
                    "local cleanup refused: {} has no owner marker",
                    member_root.display()
                )
            })?;
            if owner.trim() != run_id.as_str() {
                bail!(
                    "local cleanup refused: {} is owned by another run",
                    member_root.display()
                );
            }
        }
        if member_root.exists() {
            let processes = windows_process_ids_for_executable(&member_root.join("koi.exe"))?;
            if processes.len() > 1 {
                bail!("local cleanup refused: multiple processes use the run-owned executable");
            }
        }
        Ok(())
    }

    fn cleanup_local_run_state(&self, run_id: &RunId) -> Result<()> {
        if self.windows_member_dir(run_id).exists() {
            self.recover_windows_member(run_id)?;
        }
        Ok(())
    }

    fn recover_windows_member(&self, run_id: &RunId) -> Result<()> {
        let root = self.windows_member_dir(run_id);
        let executable = root.join("koi.exe");
        let process_ids = windows_process_ids_for_executable(&executable)?;
        if process_ids.len() > 1 {
            bail!(
                "Windows member recovery found multiple processes for {}",
                executable.display()
            );
        }
        for process_id in process_ids {
            stop_exact_windows_process(process_id, &executable)?;
        }
        self.remove_windows_member_dir(run_id, &root)
    }

    pub(crate) fn windows_member_dir(&self, run_id: &RunId) -> PathBuf {
        self.repo_root
            .join(output_path(run_id.as_str()))
            .join("windows-member")
    }

    pub(crate) fn prepare_windows_member_dir(&self, run_id: &RunId) -> Result<PathBuf> {
        let root = self.windows_member_dir(run_id);
        if root.exists() {
            bail!(
                "Windows member run directory already exists: {}",
                root.display()
            );
        }
        fs::create_dir(&root).with_context(|| format!("could not create {}", root.display()))?;
        fs::write(root.join("owner"), format!("{}\n", run_id.as_str()))?;
        fs::create_dir(root.join("program-data"))
            .with_context(|| format!("could not create program-data below {}", root.display()))?;
        fs::copy(
            self.repo_root.join("target/release/koi.exe"),
            root.join("koi.exe"),
        )
        .with_context(|| "could not stage the run-owned Windows member executable")?;
        Ok(root)
    }

    pub(crate) fn windows_member_command(&self, root: &Path) -> Result<Command> {
        let koi = root.join("koi.exe");
        if !koi.is_file() {
            bail!(
                "Windows release binary is missing at {}; build it locally first",
                koi.display()
            );
        }
        let mut command = Command::new(koi);
        command
            .env("KOI_DATA_DIR", root.join("data"))
            .env("ProgramData", root.join("program-data"))
            .env("KOI_NO_CREDENTIAL_STORE", "1")
            .env("KOI_DNS_ZONE", "internal")
            .env("KOI_LOG", "warn");
        Ok(command)
    }

    pub(crate) fn start_windows_serving_daemon(
        &self,
        root: &Path,
        ports: &crate::model::LabPorts,
        dns_port: u16,
        mdns: bool,
        webhooks_manifest: Option<&Path>,
    ) -> Result<std::process::Child> {
        // Serving variant for the Windows breadth lanes (ADR-032): HTTP on
        // the LAN, DNS public on the lane port, proxy and health runtimes
        // enabled. mDNS is opt-in (W5 announces); UDP/runtime/MCP stay off.
        let log = fs::File::create(root.join("daemon.log"))?;
        let stderr = log.try_clone()?;
        let mut command = self.windows_member_command(root)?;
        command
            .args(["--daemon", "--port"])
            .arg(ports.http.to_string())
            .args(["--http-bind", "0.0.0.0"])
            .args(["--dns-port", &dns_port.to_string(), "--dns-public"]);
        if mdns {
            command.args(["--announce-http"]);
        } else {
            command.args(["--no-mdns"]);
        }
        if let Some(manifest) = webhooks_manifest {
            command.arg(format!("--webhooks {}", manifest.display()));
        }
        command
            .args(["--no-ipc", "--no-udp", "--no-runtime", "--no-mcp-http"])
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr));
        command
            .spawn()
            .context("failed to start the run-owned Windows serving daemon")
    }

    pub(crate) fn require_windows_breadcrumb(
        &self,
        root: &Path,
        expected_endpoint: &str,
    ) -> Result<String> {
        let breadcrumb = root.join("program-data").join("koi").join("koi.endpoint");
        for _ in 0..50 {
            if let Ok(contents) = fs::read_to_string(&breadcrumb) {
                let mut lines = contents.lines();
                let endpoint = lines.next().unwrap_or_default();
                let token = lines
                    .next()
                    .unwrap_or_default()
                    .strip_prefix("dat:")
                    .unwrap_or_default();
                if endpoint == expected_endpoint && !token.is_empty() {
                    return Ok(token.to_owned());
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        bail!("run-owned Windows daemon did not write the expected breadcrumb")
    }

    pub(crate) fn remove_windows_member_dir(&self, run_id: &RunId, root: &Path) -> Result<()> {
        if root != self.windows_member_dir(run_id) {
            bail!("Windows member cleanup path escaped the exact run-owned directory");
        }
        let owner = fs::read_to_string(root.join("owner"))?;
        if owner.trim() != run_id.as_str() {
            bail!("Windows member cleanup refused: run owner does not match");
        }
        fs::remove_dir_all(root)?;
        if root.exists() {
            bail!("Windows member cleanup did not remove the exact run directory");
        }
        Ok(())
    }

    fn probe_remote(&self, node: &NodeSpec) -> Result<NodeSnapshot> {
        let expected_architecture = match node {
            NodeSpec::PuttyLinux { architecture, .. } => architecture,
            NodeSpec::LocalWindows { .. } => bail!("{} is not a remote node", node.id()),
        };
        let observed_hostname = self.remote_line(node, "hostname")?;
        let operating_system = self.remote_line(node, "uname -srm")?;
        let architecture = self.remote_line(node, "uname -m")?;
        let clock_probe_started = current_epoch()?;
        let utc_epoch = self
            .remote_line(node, "date -u +%s")?
            .parse::<i64>()
            .with_context(|| format!("node {} returned an invalid clock", node.id()))?;
        let clock_probe_finished = current_epoch()?;
        let clock_probe_span_seconds = clock_probe_finished - clock_probe_started;
        let clock_probe_midpoint = clock_probe_started + clock_probe_span_seconds / 2;
        let clock_skew_seconds = utc_epoch - clock_probe_midpoint;
        let sudo_non_interactive = self
            .transport
            .run(node, "sudo -n true")
            .is_ok_and(|out| out.status.success());

        let all_tools = REQUIRED_REMOTE_TOOLS
            .iter()
            .chain(SCENARIO_REMOTE_TOOLS.iter())
            .copied()
            .collect::<Vec<_>>();
        let tool_command = format!(
            "for x in {}; do command -v \"$x\" >/dev/null 2>&1 && echo \"$x=yes\" || echo \"$x=no\"; done",
            all_tools.join(" ")
        );
        let mut tools = parse_bool_map(&self.transport.run_checked(node, &tool_command)?);
        let nc_unix = self
            .transport
            .run(node, "nc -h 2>&1 | grep -q -- '-U'")
            .is_ok_and(|output| output.status.success());
        tools.insert("nc_unix".to_owned(), nc_unix);
        let docker_daemon = self
            .transport
            .run(node, "docker info >/dev/null 2>&1")
            .is_ok_and(|output| output.status.success());
        tools.insert("docker_daemon".to_owned(), docker_daemon);

        let services_output = self.transport.run_checked(
            node,
            "for s in koi garden-moss avahi-daemon; do a=$(systemctl is-active \"$s\" 2>/dev/null || true); e=$(systemctl is-enabled \"$s\" 2>/dev/null || true); echo \"$s|$a|$e\"; done",
        )?;
        let mut services = parse_services(&services_output);
        if let Some(koi) = services.get_mut("koi") {
            let exec = self.remote_line(
                node,
                "systemctl show koi --property=ExecStart --value 2>/dev/null || true",
            )?;
            if !exec.is_empty() {
                koi.exec_start = Some(exec);
            }
        }

        let listening_sockets = self
            .transport
            .run_checked(
                node,
                "ss -H -lntup 2>/dev/null | grep -E ':53 |:5353 |:5641 |:5642 |:5643 ' || true",
            )?
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let root = node.remote_root()?;
        let remote_root_present =
            self.remote_line(node, &format!("test -d {root} && echo yes || echo no"))? == "yes";
        let existing_artifact_sha256 = optional_remote_line(
            &self.transport,
            node,
            &format!("test -f {root}/koi && sha256sum {root}/koi | cut -d' ' -f1 || true"),
        )?;
        let existing_artifact_version = optional_remote_line(
            &self.transport,
            node,
            &format!("test -x {root}/koi && {root}/koi version 2>/dev/null | head -1 || true"),
        )?;

        let mut blockers = Vec::new();
        let mut warnings = Vec::new();
        if observed_hostname != node.hostname() {
            blockers.push(format!(
                "hostname mismatch: expected {}, observed {observed_hostname}",
                node.hostname()
            ));
        }
        if architecture != *expected_architecture {
            blockers.push(format!(
                "architecture mismatch: expected {expected_architecture}, observed {architecture}"
            ));
        }
        if clock_skew_seconds.abs() > MAX_CLOCK_SKEW_SECONDS {
            blockers.push(format!("clock skew is {clock_skew_seconds} seconds"));
        }
        for tool in REQUIRED_REMOTE_TOOLS {
            if !tools.get(*tool).copied().unwrap_or(false) {
                blockers.push(format!("required staging tool {tool} is missing"));
            }
        }
        for tool in SCENARIO_REMOTE_TOOLS {
            if !tools.get(*tool).copied().unwrap_or(false) {
                warnings.push(format!("scenario tool {tool} is missing"));
            }
        }
        if !nc_unix {
            warnings.push("scenario tool nc lacks Unix-domain socket (-U) support".into());
        }
        if !docker_daemon {
            warnings.push("Docker CLI cannot reach the daemon as the lab user".into());
        }
        if !sudo_non_interactive {
            warnings
                .push("passwordless sudo is unavailable; privileged lanes will be blocked".into());
        }
        let active_services = services
            .iter()
            .filter(|(_, service)| service.active == "active")
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        if !active_services.is_empty() {
            warnings.push(format!(
                "pre-existing active services must be preserved/restored: {}",
                active_services.join(", ")
            ));
        }
        let occupied_test_ports = listening_sockets
            .iter()
            .filter(|line| {
                TEST_PORTS
                    .iter()
                    .any(|port| line.contains(&format!(":{port} ")))
            })
            .cloned()
            .collect::<Vec<_>>();
        if !occupied_test_ports.is_empty() {
            warnings.push("one or more Koi control ports are already occupied".into());
        }
        let deploy_ready = blockers.is_empty();
        let scenario_ready = deploy_ready
            && sudo_non_interactive
            && active_services.is_empty()
            && occupied_test_ports.is_empty()
            && SCENARIO_REMOTE_TOOLS
                .iter()
                .all(|tool| tools.get(*tool).copied().unwrap_or(false))
            && nc_unix
            && docker_daemon;
        Ok(NodeSnapshot {
            id: node.id().to_owned(),
            expected_hostname: node.hostname().to_owned(),
            observed_hostname,
            address: node.address().to_owned(),
            operating_system,
            architecture,
            catalog_roles: [
                "ca",
                "member",
                "observer",
                "sink",
                "principal",
                "sdk-caller",
            ]
            .iter()
            .filter(|role| node.supports_role(role))
            .map(|role| role.to_string())
            .collect(),
            catalog_mutations: ["trust-store", "systemd"]
                .iter()
                .filter(|op| node.allows_mutation(op))
                .map(|op| op.to_string())
                .collect(),
            catalog_privilege: node.privilege().to_owned(),
            utc_epoch,
            clock_skew_seconds,
            clock_probe_span_seconds,
            sudo_non_interactive,
            tools,
            services,
            listening_sockets,
            remote_root_present,
            existing_artifact_sha256,
            existing_artifact_version,
            deploy_ready,
            scenario_ready,
            blockers,
            warnings,
        })
    }

    fn deploy_locked(
        &self,
        nodes: &[&NodeSpec],
        run_id: &RunId,
        artifact: &ArtifactIdentity,
    ) -> Result<Vec<DeployedNode>> {
        let mut deployed = Vec::new();
        for node in nodes {
            let run_dir = node.run_dir(run_id)?;
            self.transport
                .run_checked(node, &prepare_run_script(node, run_id)?)?;
            let partial = format!("{run_dir}/koi.partial");
            self.transport.copy_to(node, &artifact.path, &partial)?;
            let verify = format!(
                "set -eu; actual=$(sha256sum {partial} | cut -d' ' -f1); test \"$actual\" = {}; mv {partial} {run_dir}/koi; chmod 700 {run_dir}/koi; printf '%s\\n' {} > {run_dir}/artifact.sha256; {run_dir}/koi version 2>/dev/null | head -1",
                artifact.sha256, artifact.sha256
            );
            let version = self.transport.run_checked(node, &verify)?.trim().to_owned();
            if version.is_empty() {
                bail!(
                    "deployed artifact on {} did not report a version",
                    node.id()
                );
            }
            deployed.push(DeployedNode {
                id: node.id().to_owned(),
                address: node.address().to_owned(),
                run_dir,
                artifact_sha256: artifact.sha256.clone(),
                version,
            });
        }
        Ok(deployed)
    }

    fn acquire_lock(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        self.transport
            .run_checked(node, &acquire_lock_script(node, run_id)?)?;
        Ok(())
    }

    fn cleanup_node(&self, node: &NodeSpec, run_id: &RunId) -> Result<()> {
        // Workstation nodes on the LAN blip (wifi, suspend, driver resets);
        // the cleanup script is idempotent, so a transport-class failure is
        // retried with backoff before it is allowed to redden a run.
        let script = cleanup_script(node, run_id)?;
        let mut last: Option<anyhow::Error> = None;
        for attempt in 0..3 {
            match self.transport.run_checked(node, &script) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    let text = format!("{e:#}");
                    let transport_blip = text.contains("FATAL ERROR")
                        || text.contains("Network error")
                        || text.contains("Server unexpectedly closed");
                    if !transport_blip || attempt == 2 {
                        return Err(e);
                    }
                    last = Some(e);
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("cleanup did not run")))
    }

    fn rollback_partial(&self, nodes: &[&NodeSpec], run_id: &RunId) {
        for node in nodes.iter().rev() {
            if let Err(error) = self.cleanup_node(node, run_id) {
                eprintln!(
                    "WARNING: rollback cleanup failed on {} for {}: {error:#}",
                    node.id(),
                    run_id.as_str()
                );
            }
        }
    }

    fn node_cleanup_plan(&self, node: &NodeSpec, run_id: &RunId) -> Result<NodeCleanupPlan> {
        let lock_dir = node.lock_dir()?;
        let run_dir = node.run_dir(run_id)?;
        let lock_present =
            self.remote_line(node, &format!("test -d {lock_dir} && echo yes || echo no"))? == "yes";
        let owner = self.remote_line(
            node,
            &format!("test -f {lock_dir}/owner && cat {lock_dir}/owner || true"),
        )?;
        let run_dir_present =
            self.remote_line(node, &format!("test -d {run_dir} && echo yes || echo no"))? == "yes";
        let files = if run_dir_present {
            self.transport
                .run_checked(
                    node,
                    &format!(
                        "find {run_dir} -maxdepth 1 -mindepth 1 -printf '%f\\n' 2>/dev/null | sort"
                    ),
                )?
                .lines()
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        };
        Ok(NodeCleanupPlan {
            id: node.id().to_owned(),
            lock_dir,
            run_dir,
            lock_present,
            owner_matches: owner == run_id.as_str(),
            run_dir_present,
            disposition: cleanup_disposition(
                lock_present,
                owner == run_id.as_str(),
                run_dir_present,
            ),
            files,
        })
    }

    pub(crate) fn remote_line(&self, node: &NodeSpec, command: &str) -> Result<String> {
        Ok(self.transport.run_checked(node, command)?.trim().to_owned())
    }

    /// Run a remote command and return the raw output even when the exit
    /// status is non-zero — for steps whose failure IS the expected evidence.
    pub(crate) fn remote_output(
        &self,
        node: &NodeSpec,
        command: &str,
    ) -> Result<std::process::Output> {
        self.transport.run(node, command)
    }

    pub(crate) fn git_commit(&self) -> Result<String> {
        command_stdout_in(&self.repo_root, "git", &["rev-parse", "HEAD"])
    }

    pub(crate) fn write_json<T: serde::Serialize>(
        &self,
        relative_path: &Path,
        value: &T,
    ) -> Result<PathBuf> {
        let path = if relative_path.is_absolute() {
            relative_path.to_path_buf()
        } else {
            self.repo_root.join(relative_path)
        };
        let parent = path
            .parent()
            .context("report path has no parent directory")?;
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create report directory {}", parent.display()))?;
        let bytes = serde_json::to_vec_pretty(value)?;
        fs::write(&path, bytes)
            .with_context(|| format!("could not write report {}", path.display()))?;
        Ok(path)
    }

    pub(crate) fn write_evidence<T: crate::model::EvidenceReport>(
        &self,
        relative_json_path: &Path,
        report: &T,
    ) -> Result<PathBuf> {
        crate::evidence::write_bundle(&self.repo_root, relative_json_path, report)
    }
}

fn cleanup_disposition(
    lock_present: bool,
    owner_matches: bool,
    run_dir_present: bool,
) -> CleanupDisposition {
    match (lock_present, owner_matches, run_dir_present) {
        (true, true, _) => CleanupDisposition::Owned,
        (false, false, false) => CleanupDisposition::Absent,
        _ => CleanupDisposition::Conflict,
    }
}

fn parse_bool_map(output: &str) -> BTreeMap<String, bool> {
    output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim() == "yes"))
        .collect()
}

fn parse_services(output: &str) -> BTreeMap<String, ServiceSnapshot> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '|');
            let name = parts.next()?.trim();
            let active = parts.next()?.trim();
            let enabled = parts.next()?.trim();
            Some((
                name.to_owned(),
                ServiceSnapshot {
                    active: active.to_owned(),
                    enabled: enabled.to_owned(),
                    exec_start: None,
                },
            ))
        })
        .collect()
}

fn optional_remote_line(
    transport: &PuttyTransport,
    node: &NodeSpec,
    command: &str,
) -> Result<Option<String>> {
    let value = transport.run_checked(node, command)?.trim().to_owned();
    Ok((!value.is_empty()).then_some(value))
}

fn acquire_lock_script(node: &NodeSpec, run_id: &RunId) -> Result<String> {
    let root = node.remote_root()?;
    let lock = node.lock_dir()?;
    Ok(format!(
        "set -eu; mkdir -p {root}; if mkdir {lock} 2>/dev/null; then printf '%s\\n' {} > {lock}/owner; else owner=$(cat {lock}/owner 2>/dev/null || echo unknown); echo \"lab lock held by $owner\" >&2; exit 73; fi",
        run_id.as_str()
    ))
}

fn prepare_run_script(node: &NodeSpec, run_id: &RunId) -> Result<String> {
    let root = node.remote_root()?;
    let lock = node.lock_dir()?;
    let run_dir = node.run_dir(run_id)?;
    Ok(format!(
        "set -eu; test \"$(cat {lock}/owner)\" = {}; mkdir -p {root}/runs; test ! -e {run_dir}; mkdir {run_dir}; printf '%s\\n' {} > {run_dir}/owner",
        run_id.as_str(),
        run_id.as_str()
    ))
}

pub(crate) fn require_system_mutation(allow_system_mutation: bool) -> Result<()> {
    if !allow_system_mutation {
        bail!("system mutation refused: pass --allow-system-mutation only for a dedicated lab run");
    }
    Ok(())
}

/// Present a path the way external tools accept it. `std::fs::canonicalize`
/// hands out `\\?\`-prefixed paths on Windows; netsh rejects those as program
/// paths ("The parameter is incorrect."), so strip the prefix.
pub(crate) fn netsh_program_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    text.strip_prefix(r"\\?\")
        .map(str::to_owned)
        .unwrap_or(text)
}

/// Idempotently ensure one scenario-named inbound allow rule, program-scoped
/// to the run-owned executable. netsh reports parameter errors on STDOUT, so
/// both streams surface in the refusal.
pub(crate) fn firewall_rule(
    name: &str,
    protocol: &str,
    port: &str,
    exe: &std::path::Path,
) -> Result<()> {
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={name}"),
        ])
        .output()
        .context("netsh delete failed")?;
    let add = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={name}"),
        ])
        .args(["dir=in", "action=allow", &format!("protocol={protocol}")])
        .arg(format!("localport={port}"))
        .arg(format!("program={}", netsh_program_path(exe)))
        .output()
        .context("netsh add failed")?;
    if !add.status.success() {
        bail!(
            "firewall rule {name} was refused: stdout={} stderr={}",
            String::from_utf8_lossy(&add.stdout).trim(),
            String::from_utf8_lossy(&add.stderr).trim()
        );
    }
    Ok(())
}

/// Remove scenario-named rules and verify exact removal by name.
pub(crate) fn firewall_rules_remove(rules: &[String]) -> Result<()> {
    let mut errors = Vec::new();
    for name in rules {
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={name}"),
            ])
            .output();
        let check = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "show",
                "rule",
                &format!("name={name}"),
            ])
            .output();
        if matches!(check, Ok(output) if output.status.success()) {
            errors.push(format!("firewall rule {name} still present"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("cleanup errors: {}", errors.join("; "))
    }
}

#[cfg(test)]
mod netsh_tests {
    use super::netsh_program_path;

    #[test]
    fn netsh_program_path_strips_extended_length_prefixes() {
        assert_eq!(
            netsh_program_path(std::path::Path::new(r"\\?\F:\repo\.lab-runs\r1\koi.exe")),
            r"F:\repo\.lab-runs\r1\koi.exe"
        );
        assert_eq!(
            netsh_program_path(std::path::Path::new(r"\\?\UNC\server\share\koi.exe")),
            r"\\server\share\koi.exe"
        );
        // Plain paths pass through untouched.
        assert_eq!(
            netsh_program_path(std::path::Path::new(r"F:\repo\koi.exe")),
            r"F:\repo\koi.exe"
        );
    }
}

pub fn ensure_windows_elevated() -> Result<()> {
    #[cfg(windows)]
    {
        let status = Command::new("net.exe")
            .arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .context("failed to test Windows elevation")?;
        if status.success() {
            Ok(())
        } else {
            bail!(
                "Windows trust rotation refused before setup: run koi-lab from an elevated Administrator terminal"
            )
        }
    }
    #[cfg(not(windows))]
    {
        bail!("the Windows trust rotation must be controlled from the Windows lab node")
    }
}

pub(crate) fn windows_process_ids_for_executable(executable: &Path) -> Result<Vec<u32>> {
    if !executable.is_absolute() {
        bail!("Windows recovery executable path is not absolute");
    }
    let output = powershell_output(&windows_process_ids_script(executable))?;
    if !output.status.success() {
        bail!(
            "could not inspect run-owned Windows processes: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8(output.stdout)
        .context("Windows process inspection returned non-UTF-8 output")?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            line.trim()
                .parse::<u32>()
                .with_context(|| format!("invalid Windows process ID {line:?}"))
        })
        .collect()
}

pub(crate) fn stop_exact_windows_process(process_id: u32, executable: &Path) -> Result<()> {
    if !executable.is_absolute() {
        bail!("Windows recovery executable path is not absolute");
    }
    let output = powershell_output(&windows_process_stop_script(process_id, executable))?;
    if !output.status.success() {
        bail!(
            "could not stop exact run-owned Windows process {process_id}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    match String::from_utf8_lossy(&output.stdout).trim() {
        "stopped" | "absent" => Ok(()),
        other => bail!("Windows process stop returned unexpected output {other:?}"),
    }
}

fn powershell_path_literal(path: &Path) -> String {
    let displayed = path.display().to_string();
    let displayed = displayed.strip_prefix(r"\\?\").unwrap_or(&displayed);
    // This boundary emits a Windows PowerShell program even when koi-lab's
    // generator tests run on Unix. Never let the generator host choose the
    // separators embedded in that program.
    let windows = displayed.replace('/', r"\");
    format!("'{}'", windows.replace('\'', "''"))
}

fn powershell_output(script: &str) -> Result<std::process::Output> {
    Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .output()
        .context("failed to start Windows PowerShell")
}

fn windows_process_ids_script(executable: &Path) -> String {
    let executable = powershell_path_literal(executable);
    format!(
        "$ErrorActionPreference='Stop'; $wanted=[IO.Path]::GetFullPath({executable}); @(Get-CimInstance -ClassName Win32_Process | Where-Object {{ $null -ne $_.ExecutablePath -and [StringComparer]::OrdinalIgnoreCase.Equals([IO.Path]::GetFullPath($_.ExecutablePath),$wanted) }} | Sort-Object ProcessId | ForEach-Object {{ [string]$_.ProcessId }})"
    )
}

fn windows_process_stop_script(process_id: u32, executable: &Path) -> String {
    let executable = powershell_path_literal(executable);
    format!(
        "$ErrorActionPreference='Stop'; $wanted=[IO.Path]::GetFullPath({executable}); $process=Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId = {process_id}'; if ($null -eq $process) {{ 'absent'; exit 0 }}; if ($null -eq $process.ExecutablePath -or -not [StringComparer]::OrdinalIgnoreCase.Equals([IO.Path]::GetFullPath($process.ExecutablePath),$wanted)) {{ throw 'process executable does not match the run-owned path' }}; Stop-Process -Id {process_id} -Force; $deadline=[DateTime]::UtcNow.AddSeconds(10); while ($null -ne (Get-Process -Id {process_id} -ErrorAction SilentlyContinue) -and [DateTime]::UtcNow -lt $deadline) {{ Start-Sleep -Milliseconds 100 }}; if ($null -ne (Get-Process -Id {process_id} -ErrorAction SilentlyContinue)) {{ throw 'process did not exit' }}; 'stopped'"
    )
}

fn story_image_ref(run_id: &RunId) -> String {
    format!("koi-lab-story:{}", run_id.as_str().to_ascii_lowercase())
}

fn story_container_name(run_id: &RunId) -> String {
    format!("koi-lab-story-{}", run_id.as_str().to_ascii_lowercase())
}

fn runtime_fault_suffix(run_id: &RunId) -> String {
    run_id
        .as_str()
        .rsplit('-')
        .next()
        .unwrap_or("fault")
        .to_ascii_lowercase()
}

fn runtime_fault_container_name(run_id: &RunId, role: RuntimeFaultRole) -> String {
    format!(
        "koi-lab-runtime-{}-{}",
        role.as_str(),
        run_id.as_str().to_ascii_lowercase()
    )
}

fn runtime_fault_container_marker(run_dir: &str, role: RuntimeFaultRole) -> String {
    format!("{run_dir}/runtime-fault-{}.id", role.as_str())
}

fn runtime_fault_network_name(run_id: &RunId) -> String {
    format!(
        "koi-lab-runtime-net-{}",
        run_id.as_str().to_ascii_lowercase()
    )
}

fn runtime_fault_container_remove_script(
    node: &NodeSpec,
    run_id: &RunId,
    role: RuntimeFaultRole,
    require_present: bool,
) -> Result<String> {
    let lock_dir = node.lock_dir()?;
    let run_dir = node.run_dir(run_id)?;
    let marker = runtime_fault_container_marker(&run_dir, role);
    let container_name = runtime_fault_container_name(run_id, role);
    let required = if require_present { "true" } else { "false" };
    Ok(format!(
        "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; required={required}; if test -f {marker}; then cid=$(cat {marker}); case \"$cid\" in ''|*[!0-9a-f]*) exit 76;; esac; if docker container inspect \"$cid\" >/dev/null 2>&1; then actual=$(docker container inspect \"$cid\" | jq -r '.[0].Name + \"|\" + .[0].Config.Labels[\"org.sylin.koi.lab.owner\"] + \"|\" + .[0].Config.Labels[\"org.sylin.koi.lab.run\"] + \"|\" + .[0].Config.Labels[\"org.sylin.koi.lab.role\"]'); test \"$actual\" = \"/{container_name}|koi-lab|{}|{}\"; docker container rm --force \"$cid\" >/dev/null; elif test \"$required\" = true; then exit 76; fi; rm -f {marker}; elif test \"$required\" = true; then exit 76; fi",
        run_id.as_str(),
        run_id.as_str(),
        run_id.as_str(),
        role.as_str()
    ))
}

fn runtime_fault_network_remove_script(node: &NodeSpec, run_id: &RunId) -> Result<String> {
    let lock_dir = node.lock_dir()?;
    let run_dir = node.run_dir(run_id)?;
    let network_name = runtime_fault_network_name(run_id);
    Ok(format!(
        "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; if test -f {run_dir}/runtime-fault-network.id; then expected=$(cat {run_dir}/runtime-fault-network.id); case \"$expected\" in ''|*[!0-9a-f]*) exit 76;; esac; if docker network inspect {network_name} >/dev/null 2>&1; then actual=$(docker network inspect {network_name} | jq -r '.[0].Id + \"|\" + .[0].Labels[\"org.sylin.koi.lab.owner\"] + \"|\" + .[0].Labels[\"org.sylin.koi.lab.run\"]'); test \"$actual\" = \"$expected|koi-lab|{}\"; docker network rm {network_name} >/dev/null; fi; rm -f {run_dir}/runtime-fault-network.id; fi",
        run_id.as_str(),
        run_id.as_str(),
        run_id.as_str()
    ))
}

fn runtime_proxy_stop_script(
    node: &NodeSpec,
    run_id: &RunId,
    require_present: bool,
) -> Result<String> {
    let lock_dir = node.lock_dir()?;
    let run_dir = node.run_dir(run_id)?;
    let required = if require_present { "true" } else { "false" };
    Ok(format!(
        "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; required={required}; if test -f {run_dir}/docker-proxy.pid; then test -f {run_dir}/docker-proxy.exe; pid=$(cat {run_dir}/docker-proxy.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; if kill -0 \"$pid\" 2>/dev/null; then test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$(cat {run_dir}/docker-proxy.exe)\"; tr '\\000' ' ' </proc/\"$pid\"/cmdline | grep -F -- '{run_dir}/docker_socket_proxy.py --listen {run_dir}/docker-proxy.sock --upstream /var/run/docker.sock' >/dev/null; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; ! kill -0 \"$pid\" 2>/dev/null; elif test \"$required\" = true; then exit 76; fi; rm -f {run_dir}/docker-proxy.pid; elif test \"$required\" = true; then exit 76; fi; i=0; while test -e {run_dir}/docker-proxy.sock && test \"$i\" -lt 20; do sleep .1; i=$((i+1)); done; if test -e {run_dir}/docker-proxy.sock; then test -S {run_dir}/docker-proxy.sock; rm -f {run_dir}/docker-proxy.sock; fi",
        run_id.as_str(),
        run_id.as_str()
    ))
}

fn story_container_remove_script(
    node: &NodeSpec,
    run_id: &RunId,
    require_present: bool,
) -> Result<String> {
    let lock_dir = node.lock_dir()?;
    let run_dir = node.run_dir(run_id)?;
    let container_name = story_container_name(run_id);
    let required = if require_present { "true" } else { "false" };
    Ok(format!(
        "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; required={required}; if test -f {run_dir}/container.id; then cid=$(cat {run_dir}/container.id); case \"$cid\" in ''|*[!0-9a-f]*) exit 76;; esac; if docker container inspect \"$cid\" >/dev/null 2>&1; then actual=$(docker container inspect \"$cid\" | jq -r '.[0].Name + \"|\" + .[0].Config.Labels[\"org.sylin.koi.lab.owner\"] + \"|\" + .[0].Config.Labels[\"org.sylin.koi.lab.run\"]'); test \"$actual\" = \"/{container_name}|koi-lab|{}\"; docker container rm --force \"$cid\" >/dev/null; elif test \"$required\" = true; then exit 76; fi; rm -f {run_dir}/container.id; elif test \"$required\" = true; then exit 76; fi",
        run_id.as_str(),
        run_id.as_str(),
        run_id.as_str()
    ))
}

fn story_image_remove_script(
    node: &NodeSpec,
    run_id: &RunId,
    require_present: bool,
) -> Result<String> {
    let lock_dir = node.lock_dir()?;
    let run_dir = node.run_dir(run_id)?;
    let image_ref = story_image_ref(run_id);
    let required = if require_present { "true" } else { "false" };
    Ok(format!(
        "set -eu; guard() {{ echo \"koi-lab guard failed: $1\" >&2; exit 71; }}; lock_owner=$(cat {lock_dir}/owner 2>/dev/null) || guard \"lock owner file {lock_dir}/owner is missing\"; test \"$lock_owner\" = {} || guard \"lab lock held by '$lock_owner'\"; run_owner=$(cat {run_dir}/owner 2>/dev/null) || guard \"run owner file {run_dir}/owner is missing\"; test \"$run_owner\" = {} || guard \"run dir owned by '$run_owner'\"; required={required}; if test -f {run_dir}/image.ref; then test \"$(cat {run_dir}/image.ref)\" = {image_ref}; if docker image inspect {image_ref} >/dev/null 2>&1; then test -f {run_dir}/image.id; expected=$(cat {run_dir}/image.id); printf '%s' \"$expected\" | grep -Eq '^sha256:[0-9a-f]{{64}}$'; actual=$(docker image inspect {image_ref} | jq -r '.[0].Id'); test \"$actual\" = \"$expected\"; test \"$(docker image inspect {image_ref} | jq -r '.[0].Config.Labels[\"org.sylin.koi.lab.run\"]')\" = {}; docker image rm {image_ref} >/dev/null; elif test \"$required\" = true; then exit 76; fi; rm -f {run_dir}/image.ref {run_dir}/image.id; elif test \"$required\" = true; then exit 76; fi; rm -f {run_dir}/story-image.tar",
        run_id.as_str(),
        run_id.as_str(),
        run_id.as_str()
    ))
}

fn cleanup_script(node: &NodeSpec, run_id: &RunId) -> Result<String> {
    let root = node.remote_root()?;
    let lock = node.lock_dir()?;
    let run_dir = node.run_dir(run_id)?;
    let container_cleanup = story_container_remove_script(node, run_id, false)?;
    let runtime_container_cleanup = RuntimeFaultRole::ALL
        .into_iter()
        .map(|role| runtime_fault_container_remove_script(node, run_id, role, false))
        .collect::<Result<Vec<_>>>()?
        .join("; ");
    let runtime_network_cleanup = runtime_fault_network_remove_script(node, run_id)?;
    let image_cleanup = story_image_remove_script(node, run_id, false)?;
    let runtime_proxy_cleanup = runtime_proxy_stop_script(node, run_id, false)?;
    let systemd_cleanup =
        crate::service_lifecycle::transient_service_cleanup_script(node, run_id, false)?;
    Ok(format!(
        "set -eu; test -f {lock}/owner; test \"$(cat {lock}/owner)\" = {}; if test -d {run_dir}; then test -f {run_dir}/owner; test \"$(cat {run_dir}/owner)\" = {}; {systemd_cleanup}; {container_cleanup}; {runtime_container_cleanup}; {runtime_network_cleanup}; {image_cleanup}; if test -f {run_dir}/fixture.pid; then pid=$(cat {run_dir}/fixture.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; test -f {run_dir}/fixture.exe; if kill -0 \"$pid\" 2>/dev/null; then expected=$(cat {run_dir}/fixture.exe); test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$expected\"; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; if kill -0 \"$pid\" 2>/dev/null; then kill -KILL \"$pid\"; fi; fi; rm -f {run_dir}/fixture.pid; fi; if test -f {run_dir}/dns-blocker.pid; then pid=$(cat {run_dir}/dns-blocker.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; test -f {run_dir}/dns-blocker.exe; if kill -0 \"$pid\" 2>/dev/null; then expected=$(cat {run_dir}/dns-blocker.exe); test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$expected\"; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; if kill -0 \"$pid\" 2>/dev/null; then kill -KILL \"$pid\"; fi; fi; rm -f {run_dir}/dns-blocker.pid; fi; if test -f {run_dir}/daemon.pid; then pid=$(cat {run_dir}/daemon.pid); case \"$pid\" in ''|*[!0-9]*) exit 76;; esac; if kill -0 \"$pid\" 2>/dev/null; then exe=$(readlink -f /proc/\"$pid\"/exe); test \"$exe\" = {run_dir}/koi; kill \"$pid\"; i=0; while kill -0 \"$pid\" 2>/dev/null && test \"$i\" -lt 50; do sleep .1; i=$((i+1)); done; if kill -0 \"$pid\" 2>/dev/null; then kill -KILL \"$pid\"; fi; fi; rm -f {run_dir}/daemon.pid; fi; {runtime_proxy_cleanup}; rm -f {run_dir}/daemon.log {run_dir}/fixture.log {run_dir}/fixture.exe {run_dir}/dns-blocker.log {run_dir}/dns-blocker.exe {run_dir}/docker-proxy.log {run_dir}/docker-proxy.exe {run_dir}/docker_socket_proxy.py {run_dir}/koi.partial; for owned in {run_dir}/data {run_dir}/runtime; do if test -d \"$owned\"; then resolved=$(realpath \"$owned\"); test \"$resolved\" = \"$owned\"; rm -rf -- \"$resolved\"; fi; done; rm -f {run_dir}/koi {run_dir}/artifact.sha256 {run_dir}/owner; rmdir {run_dir}; fi; rmdir {root}/runs 2>/dev/null || true; rm -f {lock}/owner; rmdir {lock}",
        run_id.as_str(),
        run_id.as_str()
    ))
}

pub(crate) fn wait_for_http(url: &str) -> Result<()> {
    let mut last_error = String::new();
    for _ in 0..100 {
        match curl_text("GET", url, None, None) {
            Ok(body) if body.trim() == "OK" => return Ok(()),
            Ok(body) => last_error = format!("unexpected body {body:?}"),
            Err(error) => last_error = format!("{error:#}"),
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!("endpoint {url} did not become healthy: {last_error}")
}

pub(crate) fn curl_json(
    method: &str,
    url: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Result<Value> {
    let serialized = body.map(serde_json::to_string).transpose()?;
    let text = curl_text(method, url, token, serialized.as_deref())?;
    serde_json::from_str(&text).with_context(|| format!("{url} returned invalid JSON"))
}

pub(crate) fn curl_text(
    method: &str,
    url: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<String> {
    let mut command = Command::new("curl.exe");
    command.args([
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--max-time",
        "10",
        "--request",
        method,
        url,
    ]);
    if let Some(token) = token {
        command.args(["--header", &format!("x-koi-token: {token}")]);
    }
    if let Some(body) = body {
        command.args([
            "--header",
            "content-type: application/json",
            "--data-binary",
            "@-",
        ]);
        command.stdin(Stdio::piped());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .with_context(|| format!("failed to start curl.exe for {url}"))?;
        child
            .stdin
            .take()
            .context("curl stdin was not piped")?
            .write_all(body.as_bytes())
            .context("could not stream the HTTP request body to curl")?;
        let output = child
            .wait_with_output()
            .with_context(|| format!("failed to wait for curl.exe for {url}"))?;
        return curl_output(method, url, output);
    }
    let output = command
        .output()
        .with_context(|| format!("failed to start curl.exe for {url}"))?;
    curl_output(method, url, output)
}

pub(crate) fn curl_status(method: &str, url: &str, token: Option<&str>) -> Result<u16> {
    let mut command = Command::new("curl.exe");
    command.args([
        "--silent",
        "--output",
        "NUL",
        "--write-out",
        "%{http_code}",
        "--request",
        method,
        url,
    ]);
    if let Some(token) = token {
        command.args(["--header", &format!("x-koi-token: {token}")]);
    }
    let output = command
        .output()
        .with_context(|| format!("failed to query {url}"))?;
    let status = String::from_utf8(output.stdout).context("curl status was not UTF-8")?;
    status
        .trim()
        .parse::<u16>()
        .with_context(|| format!("curl returned invalid HTTP status {status:?}"))
}

fn curl_output(method: &str, url: &str, output: std::process::Output) -> Result<String> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let response = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        bail!(
            "HTTP {method} {url} failed (exit {}): {stderr}; response={response}",
            output.status.code().unwrap_or(-1)
        );
    }
    String::from_utf8(output.stdout).with_context(|| format!("{url} returned non-UTF-8 data"))
}

fn current_epoch() -> Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system clock does not fit in i64")
}

fn command_exists(program: &str) -> bool {
    Command::new("where.exe")
        .arg(program)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn command_stdout(program: &str, args: &[&str]) -> Result<String> {
    command_stdout_in(Path::new("."), program, args)
}

fn command_stdout_in(directory: &Path, program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .current_dir(directory)
        .args(args)
        .output()
        .with_context(|| format!("failed to start {program}"))?;
    if !output.status.success() {
        bail!("{program} failed with exit {}", output.status);
    }
    Ok(String::from_utf8(output.stdout)
        .with_context(|| format!("{program} returned non-UTF-8 output"))?
        .trim()
        .to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> NodeSpec {
        NodeSpec::PuttyLinux {
            id: "brook".into(),
            hostname: "stone-platinum-brook".into(),
            address: "192.168.1.44".into(),
            user: "stone".into(),
            host_key: "SHA256:abcdefghijklmnopqrstuvwxyz".into(),
            architecture: "x86_64".into(),
            remote_root: "/home/stone/koi-test".into(),
            http_port: 16541,
            peer_port: 16542,
            acme_port: 16543,
            proxy_port: 16544,
            dns_port: 16553,
            fixture_port: 16554,
            container_port: 16555,
            roles: Vec::new(),
            mutations: Vec::new(),
            privilege: "dedicated-box".into(),
            password_env: None,
        }
    }

    #[test]
    fn cleanup_is_owner_checked_and_recurses_only_into_owned_data_roots() {
        let run_id = RunId::parse("v1-20260719T000000Z-deadbeef").unwrap();
        let script = cleanup_script(&node(), &run_id).unwrap();
        assert!(script.contains("cat /home/stone/koi-test/.koi-lab-lock/owner"));
        assert!(script.contains("cat /home/stone/koi-test/runs/v1-20260719T000000Z-deadbeef/owner"));
        assert!(script.contains("test \"$resolved\" = \"$owned\""));
        assert!(script.contains("rm -rf -- \"$resolved\""));
        assert!(!script.contains("pkill"));
        assert!(script.contains("systemd-unit"));
        assert!(script.contains("sudo -n systemctl stop koi-lab-v1-"));
        assert!(!script.contains("systemctl stop koi.service"));
        assert!(script.contains("readlink -f /proc/\"$pid\"/exe"));
        assert!(script.contains("test \"$exe\" = /home/stone/koi-test/runs/"));
        assert!(script.contains("fixture.exe"));
        assert!(script.contains("dns-blocker.exe"));
        assert!(script.contains("test \"$(readlink -f /proc/\"$pid\"/exe)\" = \"$expected\""));
        assert!(script.contains("org.sylin.koi.lab.owner"));
        assert!(script.contains("org.sylin.koi.lab.run"));
        assert!(script.contains("koi-lab-story:v1-20260719t000000z-deadbeef"));
        assert!(script.contains("docker container rm --force \"$cid\""));
        assert!(script.contains("docker image rm koi-lab-story:"));
    }

    #[test]
    fn story_container_cleanup_requires_the_exact_run_identity() {
        let run_id = RunId::parse("v1-20260719T000000Z-deadbeef").unwrap();
        let container = story_container_remove_script(&node(), &run_id, true).unwrap();
        assert!(container.contains("required=true"));
        assert!(container.contains(
            "/koi-lab-story-v1-20260719t000000z-deadbeef|koi-lab|v1-20260719T000000Z-deadbeef"
        ));

        let image = story_image_remove_script(&node(), &run_id, true).unwrap();
        assert!(image.contains("required=true"));
        assert!(image.contains("test \"$actual\" = \"$expected\""));
        assert!(image.contains("org.sylin.koi.lab.run"));
    }

    #[test]
    fn runtime_fault_cleanup_requires_role_run_and_engine_identity() {
        let run_id = RunId::parse("v1-20260719T000000Z-deadbeef").unwrap();
        for role in RuntimeFaultRole::ALL {
            let script =
                runtime_fault_container_remove_script(&node(), &run_id, role, true).unwrap();
            assert!(script.contains("required=true"));
            assert!(script.contains("org.sylin.koi.lab.owner"));
            assert!(script.contains("org.sylin.koi.lab.run"));
            assert!(script.contains("org.sylin.koi.lab.role"));
            assert!(script.contains(&format!("|{}\"", role.as_str())));
        }

        let network = runtime_fault_network_remove_script(&node(), &run_id).unwrap();
        assert!(network.contains("runtime-fault-network.id"));
        assert!(network.contains("test \"$actual\" = \"$expected|koi-lab|v1-"));
        assert!(network.contains("docker network rm koi-lab-runtime-net-"));
    }

    #[test]
    fn runtime_proxy_cleanup_is_pid_executable_and_command_line_scoped() {
        let run_id = RunId::parse("v1-20260719T000000Z-deadbeef").unwrap();
        let script = runtime_proxy_stop_script(&node(), &run_id, true).unwrap();
        assert!(script.contains("required=true"));
        assert!(script.contains("docker-proxy.pid"));
        assert!(script.contains("docker-proxy.exe"));
        assert!(script.contains("readlink -f /proc/\"$pid\"/exe"));
        assert!(script.contains("/proc/\"$pid\"/cmdline"));
        assert!(script.contains("--upstream /var/run/docker.sock"));
        assert!(!script.contains("pkill"));
        assert!(!script.contains("sudo"));
    }

    #[test]
    fn lock_acquisition_is_atomic_and_records_ownership() {
        let run_id = RunId::parse("v1-20260719T000000Z-deadbeef").unwrap();
        let script = acquire_lock_script(&node(), &run_id).unwrap();
        assert!(script.contains("mkdir /home/stone/koi-test/.koi-lab-lock"));
        assert!(script.contains("v1-20260719T000000Z-deadbeef"));
        assert!(script.contains("exit 73"));
    }

    #[test]
    fn privileged_lane_requires_an_explicit_gate() {
        assert!(require_system_mutation(false).is_err());
        assert!(require_system_mutation(true).is_ok());
    }

    #[test]
    fn powershell_path_literals_are_host_independent() {
        let path = Path::new(r"F:\repo").join("quoted' dir").join("koi.exe");
        assert_eq!(
            powershell_path_literal(&path),
            r"'F:\repo\quoted'' dir\koi.exe'"
        );
    }

    #[test]
    fn windows_process_recovery_matches_one_exact_executable() {
        let executable = Path::new(r"F:\repo\.lab-runs\v1-test\windows-member\koi.exe");
        let inspection = windows_process_ids_script(executable);
        assert!(inspection.contains("Get-CimInstance -ClassName Win32_Process"));
        assert!(inspection.contains("OrdinalIgnoreCase.Equals"));
        assert!(inspection.contains("ExecutablePath"));

        let stop = windows_process_stop_script(4242, executable);
        assert!(stop.contains("ProcessId = 4242"));
        assert!(stop.contains("process executable does not match the run-owned path"));
        assert!(stop.contains("Stop-Process -Id 4242 -Force"));
        assert!(!stop.contains("Stop-Process -Name"));
        assert!(!stop.contains("taskkill"));
    }

    #[test]
    fn parsers_keep_evaluation_centralized() {
        let tools = parse_bool_map("curl=yes\njq=no\n");
        assert_eq!(tools.get("curl"), Some(&true));
        assert_eq!(tools.get("jq"), Some(&false));

        let services = parse_services("koi|active|enabled\navahi-daemon|inactive|disabled\n");
        assert_eq!(services["koi"].active, "active");
        assert_eq!(services["avahi-daemon"].enabled, "disabled");
    }

    #[test]
    fn cleanup_state_has_one_fail_closed_classification_point() {
        assert_eq!(
            cleanup_disposition(true, true, true),
            CleanupDisposition::Owned
        );
        assert_eq!(
            cleanup_disposition(true, true, false),
            CleanupDisposition::Owned
        );
        assert_eq!(
            cleanup_disposition(false, false, false),
            CleanupDisposition::Absent
        );
        for state in [
            (true, false, false),
            (true, false, true),
            (false, false, true),
            (false, true, false),
            (false, true, true),
        ] {
            assert_eq!(
                cleanup_disposition(state.0, state.1, state.2),
                CleanupDisposition::Conflict
            );
        }
    }
}
