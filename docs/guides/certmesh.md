# Certmesh (provisional)

**Provisional.** Everything on this page is provisional under STACK-0001 D7:
the `/v1/certmesh` routes, the `certmesh.peers_changed` event and the
options below may change or go away in any release. The OpenAPI document
marks each operation and the `certmesh` tag with `x-koi-provisional: true`.
Build nothing that has to keep working on them.

Certmesh is being rebuilt as an operator-signed roster
([ADR-048](../adr/048-certmesh-signed-roster.md)). This build holds a
roster that is given to it and keeps links to the machines the roster
lists. It cannot found or join a mesh yet, issue certificates or serve
ACME; those come in later phases. The document formats are in
[certmesh-format](../reference/certmesh-format.md) and the link rules in
[certmesh-links](../reference/certmesh-links.md).

## What a machine does

A machine that has not been given a mesh is **not a member**: it opens no
peer port and sends nothing. Once given the pin of a mesh (the hash of the
mesh's first roster), it:

- opens its peer port (TCP, 5642 by default) and keeps one link to each
  machine its roster lists, over TLS with the machine keys;
- accepts a newer roster from any link, on the roster's signatures alone,
  and passes it to every other link at once;
- announces its peer port over Koi's mDNS under a tag only holders of the
  pin can match (service type `_koi-certmesh._tcp`), so members find each
  other's addresses on the local network, even after the addresses change;
- refuses every machine its roster does not list.

The status says which state the machine is in and why, for example
"alone: none of the other 2 members can be reached", or that members
cannot call this machine and its peer port should be opened.

## Routes

All four need the daemon token (`x-koi-token`), the reads included.

| Route | Does |
| --- | --- |
| `GET /v1/certmesh/status` | State and reason, key, pin, roster hash, number and epoch, freshness, and each link with its state, address and whether calls answer both ways |
| `GET /v1/certmesh/peers` | The machines whose link is Joined, with their roster names |
| `POST /v1/certmesh/pin` | `{"pin": "<hex>", "hints": ["host:port", ...]}`: gives this machine its mesh, and addresses to call. A different pin later is refused |
| `POST /v1/certmesh/offer` | `{"proof": ["<base64 frame>", ...], "stamps": [...]}`: offers a hand-built proof, the first roster first, as a member would. Answers `adopted`, `ignored` or an error |

`/pin` and `/offer` stand in for founding and joining, which replace them.

## Events

`GET /v1/events` sends `certmesh.peers_changed` with `{"peers": [...]}`
each time the set of Joined peers changes. An application that follows it
sees a removed machine leave as soon as this machine adopts the roster
that removes it.

## Options

| Option | Environment | Default |
| --- | --- | --- |
| `--no-certmesh` | `KOI_NO_CERTMESH` | off: Certmesh runs, idle until given a pin |
| `--peer-port` | `KOI_PEER_PORT` (config `peer_port`) | 5642 |
| `--peer-bind` | `KOI_PEER_BIND` | `0.0.0.0` (IPv4 only) |

The installer does not open the peer port in a firewall. A member whose
peer port is closed still joins by calling the others, and its status says
how many members cannot call it. A per-user Koi binds the peer port too,
once it is given a mesh, so it cannot share 5642 with a machine-wide Koi
on the same host; give one of them another `--peer-port`.
