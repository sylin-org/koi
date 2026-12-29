//! Shared Operator diagnostics. Never use a resolver result as the dial address.
use super::{Route, select};
use crate::{
    kernel::{
        Kernel,
        grant::{CallerContext, Role},
    },
    network::route_tls::connector_for,
    surfaces::{http::HttpProviders, https::HttpsInfoResponse},
};
use http_body_util::Empty;
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use koi_wire::{ExplainStep, Explanation, ObservationState, StepStatus};
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout},
};

type Error = Box<dyn std::error::Error + Send + Sync>;
const LIMIT: Duration = Duration::from_secs(2);
const INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub(crate) enum CheckError {
    #[error("An active check requires the unscoped local Operator listener.")]
    Forbidden,
    #[error(
        "Expected a selected local HTTPS hostname or a verified joined peer route on port 443."
    )]
    Invalid,
    #[error("One active diagnostic at a time, at most once per ten seconds.")]
    Busy,
}

// Membership of a label does not authenticate an mDNS address or port.
pub(super) fn eligible(kernel: &Kernel, info: &HttpsInfoResponse, route: &Route<'_>) -> bool {
    if !info.active {
        return false;
    }
    if route.local {
        return route.address.is_loopback();
    }
    if route.port != 443
        || route.address.is_loopback()
        || route.address.is_multicast()
        || route.address.is_unspecified()
    {
        return false;
    }
    info.mesh_routes.iter().any(|row| {
        row.fqdn == route.host
            && kernel.store().links.snapshot().rows.iter().any(|link| {
                // Roster names preserve OS casing. Only DNS case may differ.
                link.peer_name.eq_ignore_ascii_case(&row.machine)
                    && link.state == "joined"
                    && link.address_proven
                    && link
                        .address
                        .parse::<SocketAddr>()
                        .is_ok_and(|addr| addr.ip() == route.address)
            })
    })
}

pub(crate) async fn active(
    kernel: &Kernel,
    caller: &CallerContext,
    providers: &HttpProviders,
    name: &str,
) -> Result<Explanation, CheckError> {
    with_resolver(kernel, caller, providers, name, |host| {
        (host, 0)
            .to_socket_addrs()
            .map(|a| a.map(|v| v.ip()).collect())
    })
    .await
}

async fn with_resolver(
    kernel: &Kernel,
    caller: &CallerContext,
    providers: &HttpProviders,
    name: &str,
    resolve: impl FnOnce(&str) -> std::io::Result<Vec<IpAddr>> + Send + 'static,
) -> Result<Explanation, CheckError> {
    if !matches!(caller.role(), Role::Operator | Role::AgentRead)
        || caller.network_scope().is_some()
    {
        return Err(CheckError::Forbidden);
    }
    super::parse_authority(name).ok_or(CheckError::Invalid)?;
    let pond = providers.https_pond.as_ref().ok_or(CheckError::Invalid)?;
    let info = pond.info();
    let route = select(&info, name)
        .filter(|r| eligible(kernel, &info, r))
        .ok_or(CheckError::Invalid)?;
    let mut answer = route
        .describe(kernel, caller, &info)
        .ok_or(CheckError::Invalid)?;
    let mut permit = pond
        .diagnostic
        .clone()
        .try_lock_owned()
        .map_err(|_| CheckError::Busy)?;
    if permit.is_some_and(|start| start.elapsed() < INTERVAL) {
        return Err(CheckError::Busy);
    }
    *permit = Some(Instant::now());
    let pem = providers
        .certmesh_node
        .as_ref()
        .and_then(|n| n.web_root_pem())
        .ok_or(CheckError::Invalid)?;
    let mut probe = Probe {
        kernel,
        answer: &mut answer,
        stage: "system_dns",
    };
    let host = route.host.to_owned();
    let result: Result<(), Error> = async {
        let _permit = if info.system_trust.split_dns_method == "off" {
            probe.record(
                true,
                "OS DNS disabled by policy. Checking the verified address directly.".into(),
            );
            permit
        } else {
            // The OS resolver can outlive the caller. Hold the permit until it returns.
            let lookup = tokio::task::spawn_blocking(move || {
                let result = resolve(&host);
                (permit, result)
            });
            let (permit, addresses) = timeout(LIMIT, lookup)
                .await
                .map_err(|_| "System DNS timed out.")??;
            compare_addresses(&addresses?, route.address)?;
            probe.record(true, format!("System DNS matches {}.", route.address));
            permit
        };
        probe.stage = "tcp";
        let current = pond.info();
        if select(&current, name)
            .filter(|r| eligible(kernel, &current, r))
            .as_ref()
            != Some(&route)
        {
            return Err("Route changed during lookup. No connection attempted.".into());
        }
        probe.connect(&route, &pem).await
    }
    .await;
    if let Err(error) = result {
        probe.record(false, error.to_string());
    }
    let now = kernel.now_ms();
    for step in &mut answer.steps {
        step.age_ms = step.last_observed_ms.map(|at| now.saturating_sub(at));
    }
    Ok(answer)
}

struct Probe<'a> {
    kernel: &'a Kernel,
    answer: &'a mut Explanation,
    stage: &'static str,
}
impl Probe<'_> {
    fn record(&mut self, ok: bool, detail: String) {
        self.answer.steps.push(ExplainStep {
            layer: self.stage.into(),
            observer: "koi.check".into(),
            detail,
            status: if ok {
                StepStatus::Ok
            } else {
                StepStatus::Failed
            },
            observation: (self.stage == "http" && ok).then_some(ObservationState::Responding),
            last_observed_ms: Some(self.kernel.now_ms()),
            age_ms: Some(0),
        });
    }
    async fn connect(&mut self, route: &Route<'_>, pem: &str) -> Result<(), Error> {
        let addr = SocketAddr::new(route.address, route.port);
        let stream = timeout(LIMIT, TcpStream::connect(addr))
            .await
            .map_err(|_| "TCP connection timed out.")??;
        self.record(true, format!("Connected to {addr}."));
        self.stage = "tls";
        let tls = connector_for(pem, b"http/1.1")?;
        let session = timeout(
            LIMIT,
            tls.connect(ServerName::try_from(route.host.to_owned())?, stream),
        )
        .await
        .map_err(|_| "TLS handshake timed out.")??;
        let (is_pq, kx_name) = crate::network::route_tls::describe_kx_group(session.get_ref().1);
        let kx_label = if is_pq {
            format!("post-quantum {kx_name}")
        } else {
            format!("classical {kx_name}")
        };
        self.record(
            true,
            format!("Verified hostname against the Koi Web Root ({kx_label})."),
        );
        self.stage = "http";
        let host = if route.port == 443 {
            route.host.to_owned()
        } else {
            format!("{}:{}", route.host, route.port)
        };
        let request = Request::head("/")
            .header("host", host)
            .header("connection", "close")
            .body(Empty::<Bytes>::new())?;
        let status = timeout(LIMIT, async {
            let (mut sender, connection) = http1::handshake(TokioIo::new(session)).await?;
            let response = sender.send_request(request);
            tokio::pin!(response);
            tokio::select! {
                reply=&mut response=>reply,
                result=connection=>{result?;response.await}
            }
        })
        .await
        .map_err(|_| "HTTP HEAD / timed out.")??
        .status();
        self.record(
            !status.is_server_error(),
            format!("HEAD / returned {status} (ordinary HTTPS, no redirects followed)."),
        );
        Ok(())
    }
}

fn compare_addresses(addresses: &[IpAddr], expected: IpAddr) -> Result<(), Error> {
    if addresses.is_empty() {
        return Err("System DNS returned no addresses.".into());
    }
    if addresses
        .iter()
        .any(|ip| ip.to_canonical() != expected.to_canonical())
    {
        return Err("System DNS differs from the selected route. Check the managed hosts block and local DNS overrides. No connection attempted.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_check_matches_dns_case_but_requires_the_same_proven_peer() {
        let kernel = Kernel::new();
        let info = HttpsInfoResponse {
            active: true,
            mesh_routes: vec![crate::surfaces::https::MeshRouteRow {
                prefix: "koi".into(),
                machine: "workstation".into(),
                fqdn: "koi.workstation.internal".into(),
                url: "https://koi.workstation.internal".into(),
                address: "192.0.2.2".into(),
                port: 443,
                service_id: None,
                endpoint_id: None,
            }],
            ..Default::default()
        };
        let route = select(&info, "koi.WorkStation.internal").unwrap();
        let check = |peer: &str, state: &str, address: &str, proven| {
            let store = kernel.store();
            store.links.publish_known_changed(
                vec![koi_wire::LinkRow {
                    peer_key_id: "test".into(),
                    peer_name: peer.into(),
                    state: state.into(),
                    address: address.into(),
                    address_proven: proven,
                    peer_can_call_us: true,
                }],
                koi_wire::Coverage::Available,
                store.global_rev_counter(),
            );
            eligible(&kernel, &info, &route)
        };
        let addr = "192.0.2.2:5642";
        assert!(check("WORKSTATION", "joined", addr, true));
        assert!(!check("OTHER", "joined", addr, true));
        assert!(!check("WORKSTATION (2)", "joined", addr, true));
        assert!(!check("WORKSTATION", "joined", addr, false));
        assert!(!check("WORKSTATION", "refused", addr, true));
        assert!(!check("WORKSTATION", "joined", "192.0.2.3:5642", true));
    }

    #[test]
    fn stale_and_mixed_system_addresses_stop_before_connect() {
        let current = IpAddr::from([192, 0, 2, 2]);
        let old = IpAddr::from([192, 0, 2, 1]);
        assert!(compare_addresses(&[current], current).is_ok());
        assert!(compare_addresses(&[old], current).is_err());
        assert!(compare_addresses(&[current, old], current).is_err());
        assert!(compare_addresses(&[], current).is_err());
    }

    #[tokio::test]
    async fn shared_limit_and_real_https_head_on_one_selected_loopback_route() {
        exercise_route(false).await;
    }

    #[tokio::test]
    async fn disabled_os_dns_skips_lookup_but_still_checks_https() {
        exercise_route(true).await;
    }

    async fn exercise_route(off: bool) {
        use crate::{
            certmesh::{CertmeshNode, FoundSpaceRequest},
            network::dns::DnsZone,
            surfaces::{http::bind_and_serve_with_providers, https::HttpsPondHandle},
        };
        let addr = "127.0.0.1:0".parse().unwrap();
        let kernel = Kernel::new();
        let op = CallerContext::local_operator();
        let node = CertmeshNode::start(addr, "node", kernel.clone(), None).unwrap();
        node.found_space(FoundSpaceRequest {
            name: "lab".into(),
            suffix: "internal".into(),
            mode: koi_roster::RosterMode::Manual,
            machine_name: None,
            recovery_words: None,
        })
        .unwrap();
        let hp = HttpsPondHandle::new();
        let providers = HttpProviders {
            https_pond: Some(hp.clone()),
            certmesh_node: Some(node.clone()),
            ..Default::default()
        };
        let server =
            bind_and_serve_with_providers(addr, kernel.clone(), providers.clone(), op.clone())
                .await
                .unwrap();
        let mut info = hp.subscribe_info();
        let mut cfg = crate::surfaces::https::SystemTrustConfig::default();
        if off {
            cfg.os_dns = crate::platform::OsDns::Off;
        }
        hp.arm_with_trust(
            Some(addr),
            None,
            Some(server.addr),
            node.clone(),
            DnsZone::new("internal", kernel.clone()),
            kernel.clone(),
            cfg,
        );
        timeout(
            Duration::from_secs(5),
            info.wait_for(|i| {
                i.active
                    && !i.routes.is_empty()
                    && (!off || i.system_trust.split_dns_method == "off")
            }),
        )
        .await
        .unwrap()
        .unwrap();
        let name = "koi.node.internal";
        let never =
            |_: &str| -> std::io::Result<Vec<IpAddr>> { panic!("must reject before resolver") };
        assert!(matches!(
            with_resolver(&kernel, &op, &providers, "unlisted.node.internal", never).await,
            Err(CheckError::Invalid)
        ));
        let agent = op.narrow_for_mcp(Some("lan".into())).unwrap();
        assert!(matches!(
            with_resolver(&kernel, &agent, &providers, name, never).await,
            Err(CheckError::Forbidden)
        ));
        let agent = op.narrow_for_mcp(None).unwrap();
        let answer = with_resolver(&kernel, &agent, &providers, name, move |host| {
            assert!(!off, "OS lookup disabled");
            assert_eq!(host, "koi.node.internal");
            Ok(vec![IpAddr::from([127, 0, 0, 1])])
        })
        .await
        .unwrap();
        let layers = answer
            .steps
            .iter()
            .filter(|s| s.observer == "koi.check")
            .map(|s| {
                assert_eq!(s.status, StepStatus::Ok, "{s:?}");
                s.layer.as_str()
            })
            .collect::<Vec<_>>();
        if off {
            assert!(
                answer
                    .steps
                    .iter()
                    .any(|s| s.layer == "system_dns" && s.detail.contains("disabled by policy"))
            );
        }
        assert_eq!(layers, ["system_dns", "tcp", "tls", "http"]);
        assert!(matches!(
            with_resolver(&kernel, &op, &providers, name, never).await,
            Err(CheckError::Busy)
        ));
        let client = koi_wire::KoiClient::new(format!("http://{}", server.addr));
        assert!(matches!(
            client.check_route(name).await,
            Err(koi_wire::ClientError::Api { status: 429, .. })
        ));
        let req = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"koi_explain","arguments":{"target":name,"active_check":true}}});
        let raw = client
            .request_bytes(
                "POST",
                "/v1/mcp",
                Some(serde_json::to_vec(&req).unwrap()),
                None,
            )
            .await
            .unwrap();
        assert!(String::from_utf8(raw).unwrap().contains("ten seconds"));
        hp.shutdown().await;
        server.shutdown().await;
        node.shutdown().await;
    }
}
