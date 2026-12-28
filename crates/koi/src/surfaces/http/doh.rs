//! DNS-over-HTTPS (RFC 8484) endpoint (`GET/POST /dns-query`) backed directly by `DnsZone`.
//!
//! Enables iOS/macOS `.mobileconfig` profiles, browsers, and mobile clients to resolve
//! `*.<suffix>` names over Koi's existing trusted HTTPS listener with zero extra ports.

use super::*;
use axum::body::Bytes;
use axum::http::Uri;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

const DNS_MESSAGE_MIME: &str = "application/dns-message";
const MAX_DOH_QUERY_BYTES: usize = 4096;

pub(super) async fn doh_get(
    State(state): State<HttpState>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let dns_param = uri
        .query()
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("dns=")))
        .ok_or_else(|| ApiError::BadRequest("missing `dns` query parameter".into()))?;
    let raw = URL_SAFE_NO_PAD
        .decode(dns_param.trim())
        .map_err(|_| ApiError::BadRequest("invalid base64url `dns` query parameter".into()))?;
    answer_doh(&state, &raw)
}

pub(super) async fn doh_post(
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<Response, ApiError> {
    answer_doh(&state, &body)
}

fn answer_doh(state: &HttpState, raw: &[u8]) -> Result<Response, ApiError> {
    if raw.is_empty() || raw.len() > MAX_DOH_QUERY_BYTES {
        return Err(ApiError::BadRequest(
            "DNS wire message must be between 1 and 4096 bytes".into(),
        ));
    }
    let zone = state
        .providers
        .dns_zone
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("local DNS zone is not enabled".into()))?;
    let is_loopback = state.default_caller.role() == Role::Operator;
    let reply = zone
        .answer_wire_for_client(raw, is_loopback)
        .ok_or_else(|| ApiError::BadRequest("malformed DNS wire query".into()))?;
    Ok((
        [
            (header::CONTENT_TYPE, DNS_MESSAGE_MIME),
            (header::CACHE_CONTROL, "max-age=30"),
        ],
        reply,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Kernel;
    use crate::network::dns::DnsZone;
    use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE};

    #[test]
    fn doh_answers_dns_message_wire_query_and_rejects_oversized() {
        let kernel = Kernel::new();
        let zone = DnsZone::new("internal", Arc::clone(&kernel));
        zone.put_operator_record(&DnsRecordSpec {
            name: "portal".into(),
            rtype: "A".into(),
            value: "192.168.1.50".into(),
            ttl_secs: 60,
        })
        .unwrap();

        let (_tx, rx) = watch::channel(false);
        let state = HttpState {
            kernel,
            providers: HttpProviders {
                dns_zone: Some(zone),
                ..HttpProviders::default()
            },
            default_caller: CallerContext::pond_read_only(),
            shutdown: rx,
            token_required: false,
            acme: acme::AcmeStore::new(),
            ssh_ca: ssh_ca::SshCaState::new(),
            jwt_svid: identity::JwtSvidState::new(),
        };

        let mut pkt = Packet::new_query(99);
        pkt.questions.push(Question::new(
            Name::new("portal.internal").unwrap(),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        let wire = pkt.build_bytes_vec().unwrap();
        let resp = answer_doh(&state, &wire).unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            DNS_MESSAGE_MIME
        );
        assert!(answer_doh(&state, &[]).is_err());
        assert!(answer_doh(&state, &[0u8; MAX_DOH_QUERY_BYTES + 1]).is_err());
    }
}
