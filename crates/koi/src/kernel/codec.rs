//! Shell grammar and output framing. Execution remains subject to the daemon permit.
use super::grant::{CallerContext, Fact, discovery_permit};
use super::query::QUERY_LIMITS;
use koi_wire::{QueryRequest, Source};
use linqr_codec::{
    Codec, CodecBuilder, CodecErgonomics, CodecError, HotCodecCache, WireFormat, WireFraming,
};
use linqr_wire::{Questions, WireQuery, WireResponse};
use serde_json::Value;
use std::io::{self, Write};
use std::sync::OnceLock;

fn register<T: Fact>(
    builder: CodecBuilder,
    caller: &CallerContext,
    aliases: &[&str],
) -> CodecBuilder {
    if !caller.can_read(T::SOURCE) {
        return builder;
    }
    let questions = discovery_permit::<T>(caller).answers(QUERY_LIMITS);
    builder.questions(T::SOURCE.as_str(), aliases, &questions)
}

fn catalog(caller: CallerContext) -> HotCodecCache {
    let builder = Codec::builder().ergonomics(CodecErgonomics {
        case_insensitive_string_ops: true,
        merge_multiple_where: true,
        normalize_enum_hyphens: true,
        analytics: true,
    });
    let builder = register::<koi_wire::ServiceRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::EndpointRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::EvidenceRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::OfferRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::MdnsRecordRow>(builder, &caller, &["mdns-records"]);
    let builder = register::<koi_wire::DnsRecordRow>(builder, &caller, &["dns-records"]);
    let builder = register::<koi_wire::MachineRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::LinkRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::KnockRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::UdpBindingRow>(builder, &caller, &["udp-bindings"]);
    let builder = register::<koi_wire::AttentionRow>(builder, &caller, &[]);
    let builder = register::<koi_wire::SavedViewRow>(builder, &caller, &[]);

    HotCodecCache::new(builder.build().expect("static fact catalog"), 128)
}

/// The cache owns its immutable codec. Catalogs with different visible fields
/// must be separate, even when their cache keys also include role and epoch.
pub fn shell_cache(role_scope: &str) -> &'static HotCodecCache {
    static FULL: OnceLock<HotCodecCache> = OnceLock::new();
    static POND: OnceLock<HotCodecCache> = OnceLock::new();
    static WORKLOAD: OnceLock<HotCodecCache> = OnceLock::new();
    match role_scope.split(':').next() {
        Some("pond" | "pond_read_only") => {
            POND.get_or_init(|| catalog(CallerContext::pond_read_only()))
        }
        Some("workload") => {
            WORKLOAD.get_or_init(|| catalog(CallerContext::container_bridge("shell")))
        }
        _ => FULL.get_or_init(|| catalog(CallerContext::local_operator())),
    }
}

/// Parse clauses for a known table. The scope is a non-secret cache partition,
/// never an authentication credential. Byte offsets refer to the clause text.
pub fn parse_shell_query(
    source: Source,
    tokens: &[String],
    role_scope: &str,
    epoch: u64,
) -> Result<WireQuery, CodecError> {
    let cache = shell_cache(role_scope);
    // The shell already removed quoting around these arguments. Preserve the
    // literal boundaries (including spaces, empty strings and JSON measures).
    if tokens
        .iter()
        .any(|s| s.is_empty() || s.contains(char::is_whitespace) || s.contains(['\'', '"']))
    {
        return Ok(cache
            .codec()
            .parse_tokens_for(source.as_str(), tokens)?
            .query);
    }
    let input = tokens.join(" ");
    Ok(cache
        .scoped(role_scope, epoch)
        .parse_for(source.as_str(), &input)?
        .query
        .clone())
}

/// Recover LinqR's transport discriminant from Koi's untagged v1 answer value.
pub fn write_answer(
    req: &QueryRequest,
    value: Value,
    format: WireFormat,
    framing: WireFraming,
    sink: impl Write,
) -> io::Result<()> {
    let response = match value {
        Value::Array(rows) if req.query.group_by.is_some() => WireResponse::Groups(rows),
        Value::Array(rows) => WireResponse::Rows(rows),
        Value::Bool(exists) => WireResponse::Exists(exists),
        Value::Number(n) => WireResponse::Count(
            n.as_u64()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid count"))?,
        ),
        Value::Object(summary) if req.query.aggregate.is_some() => WireResponse::Summary(summary),
        page if req.query.page || req.query.cursor.is_some() => {
            WireResponse::Page(serde_json::from_value(page)?)
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected query answer",
            ));
        }
    };
    format.write_with(&response, framing, sink)
}
