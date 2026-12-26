//! Authenticated member calls only. The daemon remains the final authority
//! for route availability, mutual proof, and revocation while streaming.
use super::*;
use koi_wire::member::{valid_key_id, valid_name};
use tokio::time::timeout;

pub(super) fn loopback(value: &str) -> std::result::Result<SocketAddr, String> {
    let addr = value.parse::<SocketAddr>().map_err(|e| e.to_string())?;
    if !addr.ip().to_canonical().is_loopback() {
        return Err("tunnel listener must be loopback".into());
    }
    Ok(addr)
}

async fn resolve(url: &str, target: &str) -> companion::Result<(String, String)> {
    let target = target.trim_end_matches('.').to_ascii_lowercase();
    if target.split('.').any(|s| dns_label(s).is_err()) {
        return Err("invalid member name".into());
    }
    let client = companion::local(url)?;
    let prefix = target.split('.').next().ok_or("missing prefix")?;
    if prefix == "koi" {
        return Err("reserved member prefix".into());
    }
    let view = client.mesh_peers(prefix).await?;
    if view.roster_stale || view.coverage != koi_wire::Coverage::Available {
        return Err("verified member inventory unavailable".into());
    }
    let mut found = None;
    for peer in view.peers {
        let short = format!("{prefix}.{}", peer.machine_name);
        if !peer.is_local
            && peer.member_callable
            && peer.trust_state == koi_wire::TrustState::Verified
            && peer.fqdn == format!("{short}.{}", view.suffix)
            && valid_name(&peer.fqdn)
            && valid_key_id(&peer.machine_key_id)
            && (target == peer.fqdn || target == short || target == prefix)
            && found.replace((peer.fqdn, peer.machine_key_id)).is_some()
        {
            return Err("ambiguous member target, specify an exact FQDN".into());
        }
    }
    found.ok_or_else(|| "no verified member route for target".into())
}

pub use koi_wire::member::connect_on as connect;
use koi_wire::member::dial_member as dial;

pub(super) async fn call(url: &str, opts: CallArgs) -> companion::Result<()> {
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Bytes, header};
    use std::io::Write;
    if !opts.path.starts_with('/') || opts.path.starts_with("//") || opts.path.contains('#') {
        return Err("expected an origin-relative path".into());
    }
    let default = if opts.data.is_some() { "POST" } else { "GET" };
    let method = opts
        .method
        .as_deref()
        .unwrap_or(default)
        .parse::<hyper::Method>()?;
    if method == hyper::Method::CONNECT {
        return Err("CONNECT is not supported".into());
    }
    let mut request = hyper::Request::builder().method(method).uri(&opts.path);
    for field in opts.headers {
        let (key, value) = field.split_once(':').ok_or("expected HEADER: VALUE")?;
        let key = key.parse::<header::HeaderName>()?;
        if matches!(
            key.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "upgrade"
                | "forwarded"
        ) || key.as_str().starts_with("x-koi-")
            || key.as_str().starts_with("x-forwarded-")
        {
            return Err("reserved HTTP header".into());
        }
        request = request.header(key, value.trim().parse::<header::HeaderValue>()?);
    }
    let (name, id) = resolve(url, &opts.target).await?;
    let req = request
        .header(header::HOST, &name)
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(opts.data.unwrap_or_default())))?;
    let stream = dial(&name, &id).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    let response = timeout(Duration::from_secs(30), sender.send_request(req)).await??;
    let status = response.status();
    let mut body = response.into_body();
    while let Some(frame) = body.frame().await {
        if let Ok(bytes) = frame?.into_data() {
            std::io::stdout().lock().write_all(&bytes)?;
        }
    }
    if !status.is_success() {
        return Err(format!("member returned {status}").into());
    }
    Ok(())
}

pub(super) async fn listen(url: &str, target: &str, listen: SocketAddr) -> companion::Result<()> {
    let (name, id) = resolve(url, target).await?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!("Listening on {} for {name}", listener.local_addr()?);
    let mut tasks = tokio::task::JoinSet::new();
    let stop = run::interrupt();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            result=&mut stop=>{result?;break;}
            Some(_)=tasks.join_next()=>{}
            accepted=listener.accept(),if tasks.len()<128=>{
                let (mut socket,peer)=accepted?;
                if !peer.ip().to_canonical().is_loopback(){continue;}
                let (name,id)=(name.clone(),id.clone());
                tasks.spawn(async move{
                    match dial(&name,&id).await{
                        Ok(mut pipe)=>{let _=tokio::io::copy_bidirectional(&mut socket,&mut pipe).await;}
                        Err(e)=>eprintln!("member unavailable: {e}"),
                    }
                });
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}
