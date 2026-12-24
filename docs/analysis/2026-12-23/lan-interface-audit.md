# Koi LAN interface audit

23 December 2026 · Source and installed baseline `aa6dea3b`

[Implementation, joint S² packet checks and follow-up work](lan-selection-and-code-ownership.md)

**Koi can send an announcement over Ethernet that directs peers to a container bridge.** The controlled tests reproduced that choice. No such mismatch appeared in the live sample. The duplicate S² instance came from S²'s independent IPv6 announcements.

## Evidence

A Windows observer saw 15 joined peers, each with three HTTPS route advertisements and one MCP advertisement. All 60 records and all 45 selected routes matched the corresponding proven Certmesh peer address. A second observer queried both service types on a host with an active Docker bridge. All four IPv4 replies came from its Ethernet address and contained that same address on port 443. These checks describe a running network. They do not cover boot, failover or every possible outgoing interface.

Two offline Linux checks exercised the selectors and DNS-SD packet handling with synthetic inputs. The selector test substituted interface lists for OS enumeration and assumed multicast joins succeeded for up interfaces only. It used the transmit ranking from the daemon. The selected transmit address below is a decision in code, not an observation of the OS sending a packet.

| Interfaces in enumeration order | Address in routes and automatic invite hints | Multicast transmit choice |
| --- | --- | --- |
| Ethernet 192.168.50.5, Docker 172.17.0.1 | Ethernet | Ethernet |
| Docker first, same pair | Docker | Ethernet |
| Docker down but still addressed, Ethernet up | Docker | Ethernet |
| Docker alone | Docker | Docker |
| WSL-style adapter 172.20.0.1, Ethernet 192.168.50.5 | Virtual adapter | Ethernet |
| Ethernet 10.0.0.2, virtual bridge 192.168.99.1 | Ethernet | Virtual bridge |
| Physical LAN 172.22.5.7 alone | Physical LAN | Physical LAN |
| IPv4 link-local alone | None | OS default attempted |

The packet check used the LAN publication predicate, packet encoder, observation cache and route selector for a synthetic roster member. IPv4 link-local, IPv6 link-local without a scope, and bridge addresses all passed. Loopback and unspecified addresses were excluded. Ordinary LAN IPv4 and IPv6 ULA worked. These checks did not establish network reachability or grant caller identity.

## Findings in priority order

1. **Two independent choices can disagree.** [Multicast](../../../crates/koi/src/network/mdns.rs#L468) tries every candidate, including virtual interfaces. It records link state without requiring it for a join. It prefers 192.168 over 10 over private 172, attempts the OS default when no explicit join succeeds, and ignores failure to pin the sending interface. [HTTPS and DNS](../../../crates/koi/src/surfaces/https.rs#L1900) and [automatic invitation hints](../../../crates/koi/src/certmesh/node.rs#L3199) each take the first private IPv4 in enumeration order, then the first remaining candidate. Those choices also affect onboarding URLs and router instructions. [Route publication](../../../crates/koi/src/surfaces/https.rs#L1513) uses the TLS listener's port but does not check whether it listens on the selected IP.
2. **Discovery loses interface information.** The [receiver](../../../crates/koi/src/network/mdns.rs#L506) uses one socket and the same `multicast` label for all links. Replies use the selected transmit interface. A record learned on one link can enter the shared cache used by another. The [address filter](../../../crates/koi/src/network/mdns.rs#L147) accepts unscoped link-local destinations. [Route selection](../../../crates/koi/src/surfaces/https.rs#L1605) checks a roster name and prefers IPv4. It does not establish that the address belongs to that member. [Member calls](../../../crates/koi/src/surfaces/mesh.rs#L136) still require independent machine proof.
3. **Recovery can preserve a stale address.** The [supervisor](../../../crates/koi/src/network/mdns.rs#L86) detects IPv4 changes and rejoins, retaining local offers. The [HTTPS coordinator](../../../crates/koi/src/surfaces/https.rs#L1074) has no direct interface-change subscription. Other events can refresh routes, but the [onboarding door](../../../crates/koi/src/surfaces/https.rs#L804) is published on a change in eligibility only. An initial loopback fallback can stay unpublished after the LAN appears, or an old address can survive a change.

## Recommended change

Give Koi one shared view of eligible LAN interfaces and addresses. Respect explicit bindings. In automatic mode exclude known internal container links, prefer an operational LAN backed by route evidence, and allow an explicit selection on isolated networks or intentional bridges. Keep real 172.16.0.0/12 networks and deliberately bridged LANs working. With no eligible link, retain local access and suspend LAN publication until a usable address appears.

Use the same selection for multicast, route records, DNS, onboarding and automatic hints. Associate received records and replies with the receiving link. Refresh or withdraw affected records together on address, link or route changes. Do not use an unscoped link-local address as a remote route. Preserve the separate [container workload listener](../../../crates/koi/src/platform/linux/mod.rs#L572) and [opt-in container offers](../../../crates/koi/src/workloads/oci.rs#L120). A container service can still be published through the host's eligible LAN address.

**Acceptance test.** Boot with only a container bridge, add Ethernet, change its address, disconnect it and reconnect it. Observe both links. Verify the advertised address, source interface, selected routes, DNS and invitation hints at each transition. Repeat with a real LAN in 172.16.0.0/12, a virtual 192.168 link, a loopback-only TLS bind and a failed multicast interface selection. Verify that local and workload access survive and that no stale or internal endpoint is published.
