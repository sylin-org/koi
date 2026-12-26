#![forbid(unsafe_code)]
use koi::network::tls_front::{ResolvedRoute, TlsRouteTable, TlsRouteTarget};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::{alloc::System, collections::BTreeMap, net::SocketAddr};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

// Keep this integration binary single-test so other tests cannot contaminate the counters.
#[test]
fn sni_resolves_upstream_and_alpn_without_allocating() {
    let local = SocketAddr::from(([127, 0, 0, 1], 5641));
    let pond = SocketAddr::from(([127, 0, 0, 1], 5643));
    let lan = SocketAddr::from(([192, 0, 2, 5], 8000));
    let mapped = "[::ffff:127.0.0.1]:1000".parse().expect("mapped v4");
    let split = TlsRouteTarget {
        upstream: pond,
        loopback_upstream: Some(local),
        loopback_only: false,
        alpn_h2: true,
    };
    let table = TlsRouteTable::new();
    let max = [
        "A".repeat(63),
        "B".repeat(63),
        "C".repeat(63),
        "D".repeat(61),
    ]
    .join(".");
    let over = format!("{max}x");
    table.replace_all(
        BTreeMap::from([
            ("Door.box.internal.".into(), split),
            (max.clone(), split),
            (
                "private".into(),
                TlsRouteTarget {
                    loopback_only: true,
                    ..split
                },
            ),
        ]),
        Some(TlsRouteTarget::simple(pond)),
    );
    let region = Region::new(GLOBAL);
    for _ in 0..1024 {
        for peer in [local, mapped, lan] {
            let expected = Some(ResolvedRoute {
                upstream: if peer == lan { pond } else { local },
                alpn_h2: true,
            });
            for name in ["door.box.internal", "DOor.bOX.intERNal.", max.as_str()] {
                assert_eq!(table.resolve_target(Some(name), peer), expected);
            }
            assert_eq!(
                table.resolve_target(Some("Private."), peer),
                if peer == lan { None } else { expected }
            );
            for missing in [None, Some("other")] {
                assert_eq!(
                    table.resolve_target(missing, peer),
                    Some(ResolvedRoute {
                        upstream: pond,
                        alpn_h2: false
                    })
                );
            }
            assert!(table.resolve_target(Some(&over), peer).is_none());
            assert!(table.resolve_target(Some("é"), peer).is_none());
        }
    }
    let delta = region.change();
    assert_eq!(delta.allocations, 0);
    assert_eq!(delta.reallocations, 0);
}
