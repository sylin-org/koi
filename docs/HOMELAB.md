# Homelab and multi-machine LAN guide

This guide covers running Koi across multiple machines at home (headless Linux servers, desktops, NAS devices, and phones), configuring Pi-hole/AdGuard/Caddy/Tailscale coexistence, and understanding keeper uptime and recovery.

## Recommended homelab topology

A typical home setup has one always-on Linux box (running Docker Compose services), one or more desktops/laptops, and phones or tablets.

In a Koi space:
- Your desktop or laptop can act as the operator machine where you approve joins and manage settings.
- Your always-on Linux box should be a keeper (or co-keeper) so the space stays stamped and 48-hour per-machine web certificates renew automatically even when your desktop is powered off.
- Your offline 24-word recovery sheet lets you replace or recover your operator machine if it dies.

## Bootstrapping a headless Linux server

Certmesh ceremonies currently run through the local web UI (`http://127.0.0.1:5641/ui`) or HTTP API (`POST /v1/certmesh/*`). There are no Certmesh CLI subcommands yet.

You have two ways to set up a headless Linux server:

### Option A: Found on your desktop, join the server with `--relaxed` (simplest)

1. On your headless Linux server, install Koi in homelab mode:
   ```bash
   sudo ./target/release/koi install --machine --apply --relaxed
   ```
2. On your Windows or Linux desktop, install Koi (`koi install --machine --apply`), run `koi launch`, open Certmesh, and select "Create space" (record the 24 recovery words and complete the 3-word spot check).
3. In the desktop's Certmesh view, Koi discovers the headless server over mDNS (`_koi-door._tcp`). Click "Add all" to admit it in one click. Because the server runs with `--relaxed`, it auto-accepts, receives its 48-hour `MachineWebAuthority` and Web Root CA, and starts serving `https://koi.<server>.internal`.
4. In Governance / Duties, promote the always-on headless server to co-keeper so roster stamps and certificate renewals continue while your desktop is asleep.

### Option B: Found directly on the headless server over an SSH tunnel

If you want the headless server to be the primary operator host from the start:

1. Install Koi on the server:
   ```bash
   sudo ./target/release/koi install --machine --apply --relaxed
   ```
2. From your laptop or desktop, forward port `5641` over SSH:
   ```bash
   ssh -L 5641:127.0.0.1:5641 user@your-server
   ```
3. Open `http://127.0.0.1:5641/ui` in your local browser, go to Certmesh, and select "Create space".

## Keeper uptime, co-keeper trust, and recovery

- If the primary keeper goes offline and no co-keeper is online, existing HTTPS routes keep working until their 48-hour `MachineWebAuthority` certificates expire, and connected peers accept the last roster until its 24-hour stamp window expires.
- Promoting a machine to co-keeper streams the space's `WebRootBundle` (including `suffix_ca_key_pem`, constrained to `.<suffix>`). Promote only always-on machines you trust at the space level.
- You need the 24-word recovery sheet (or passphrase-encrypted Recovery QR Card) only when rotating or recovering operator authority on a fresh machine (`POST /v1/certmesh/recover`, which advances the roster epoch). Store the recovery sheet offline; if you generate a Recovery QR Card (`PBKDF2-HMAC-SHA256`, 600,000 rounds for new cards + `AES-256-GCM`), use a high-entropy passphrase and keep it offline or in an encrypted password manager, avoiding cloud-synced screenshots.

## Onboarding modes and home/away safety

While a machine is outside a space, Koi checks the selected interface, its network profile and any gateway approvals. The mode controls what happens once the network is allowed.

| Mode | Flag | Default on | Behavior on trusted home LAN | Behavior on public / away network |
| :--- | :--- | :--- | :--- | :--- |
| `ask` | `--onboarding ask` | Windows, macOS | Queues incoming LAN invites with a 4-word phrase for local "Accept" / "Ignore" in the UI. | Pauses LAN onboarding until you click "Trust this network". |
| `timed` | `--onboarding timed` | Linux, FreeBSD | Auto-accepts keeper invites for 15 minutes after startup, then switches to `ask`. | Pauses LAN onboarding automatically. |
| `relaxed` | `--relaxed` or `--onboarding relaxed` | Opt-in (homelab) | Keeps the onboarding door open while outside a space so you can admit a fleet with "Add all". | Pauses on untrusted or public networks. |

On the keeper's Certmesh view, eligible machines discovered over `_koi-door._tcp` (preferring IPv4 on dual-stack hosts) appear pre-checked for "Add all (N)". `relaxed` and in-window `timed` hosts join immediately; `ask` workstations wait until confirmed locally.

## Phones, tablets, and routers

Phones cannot run Koi, and `.internal` is not `.local` mDNS. Getting `https://grafana.<server>.internal` working on an iPhone or Android device requires both DNS forwarding and CA trust.

### Step 1: Forward `.internal` DNS on your router, Pi-hole, or AdGuard Home

Default whole-machine installs bind Koi's DNS listener to loopback (`127.0.0.1:53`) and do not open port `53` in the host firewall. To let your router, Pi-hole, or AdGuard Home forward `.internal` queries to a Koi machine on your LAN:

1. Edit the Koi service unit on your always-on server to bind DNS to the server's LAN IP (or `0.0.0.0:53`, or an alternate port like `0.0.0.0:5354` if Pi-hole runs on the same host) and allow `53/udp` and `53/tcp` (or `5354/udp` and `5354/tcp`) from your LAN subnet in your firewall.
2. Add a conditional forwarding rule on your network's DNS server (copy-paste snippets are also generated inside the UI's Connect Phone / Router drawer):
   - Pi-hole / dnsmasq (`/etc/dnsmasq.d/99-koi.conf`):
     ```text
     server=/internal/<koi-server-lan-ip>#53
     ```
   - AdGuard Home (Settings, DNS settings, Upstream DNS servers):
     ```text
     [/internal/]<koi-server-lan-ip>:53
     ```
   - Unbound:
     ```yaml
     forward-zone:
       name: "internal."
       forward-addr: <koi-server-lan-ip>@53
     ```

### Step 2: Install the space Web Root CA on your phone

Open the Connect Phone / Router drawer in the Koi web UI and scan the inline SVG QR code from your phone (or download the certificate directly from `http://<koi-server>:5643/v1/certmesh/apple-profile` or `/v1/certmesh/web-root`):

- iOS / iPadOS: Download and install the `.mobileconfig` profile under Settings, General, VPN & Device Management. When HTTPS and a LAN IP are active, the profile also embeds a scoped DNS-over-HTTPS (RFC 8484) configuration for your private suffix. Then complete the mandatory second step under Settings, General, About, Certificate Trust Settings and turn on "Enable Full Trust for Root Certificates" for your Koi Web Root CA. Without that toggle, Safari will still reject `.internal` HTTPS certificates.
- Android: Download the `.crt` file and install it under Settings, Security, Encryption & credentials, Install a certificate, CA certificate.

For details on post-quantum peer links, live CycloneDX 1.6 CBOM export, local ACME v2/ARI, OpenSSH CA certificates, and multi-subnet `KOI/2` route gossip / L4 TCP tunnels, see [docs/SECURITY-FEATURES.md](SECURITY-FEATURES.md).

## Coexisting with Pi-hole, AdGuard, Caddy, Traefik, and Tailscale

Koi degrades gracefully when `:53` or `:443` is already bound: it logs a warning and continues running without crashing.

### Pi-hole or AdGuard Home on the same host

- If Pi-hole or AdGuard already owns port `:53`, Koi's `--dns-bind 127.0.0.1:53` logs a warning and falls back to fenced `/etc/hosts` entries locally.
- To serve `.internal` to the whole LAN through Pi-hole or AdGuard on the same host, change Koi's `--dns-bind` in `/etc/systemd/system/koi.service` (or your OS service unit) to `127.0.0.1:5354`, reload the service, and point Pi-hole (`server=/internal/127.0.0.1#5354`) or AdGuard (`[/internal/]127.0.0.1:5354`) at it.

### Caddy or Traefik on the same host

- Koi binds `:443` lazily only after a space is founded or joined. If Caddy or Traefik already owns `:443`, Koi logs a warning (`failed to bind TLS 1.3 SNI front-door`) and stays up without `:443`.
- Options when sharing a host:
  1. Move Koi's TLS front-door to another port (edit `--tls-bind 0.0.0.0:5644` in the service unit) and access Koi routes on `:5644` or forward SNI from Caddy/Traefik to `127.0.0.1:5644`.
  2. Keep Caddy/Traefik on `:443` for external domains and use Koi for discovery, DNS, and direct-port containers (`koi.route: "port"`).

### Tailscale

Koi currently has no built-in Tailscale integration or MagicDNS coordination:
- On Windows, both Tailscale MagicDNS and Koi manage Windows NRPT rules. Verify with `Get-DnsClientNrptRule` that your `.internal` rule does not conflict with Tailnet DNS suffixes.
- To reach `.internal` names remotely over Tailscale, configure Tailscale Split DNS for `internal` pointing at a Koi node whose `--dns-bind` listens on its Tailscale IP, and ensure the remote client has the space Web Root CA installed.

## Real homelab apps: Docker, NAS, WebSockets, and Proxmox

### Docker Compose services

```yaml
services:
  grafana:
    image: grafana/grafana
    ports:
      - "3000:3000"
    labels:
      koi.announce: "grafana"
      koi.type: "_http._tcp"
      koi.health: "/api/health"

  postgres:
    image: postgres:17
    ports:
      - "5432:5432"
    labels:
      koi.announce: "postgres"
      koi.type: "_postgres._tcp"
      koi.health: "tcp"
```

- Default HTTP containers get `https://<app>.<server>.internal` across every machine in the space and withdraw automatically when stopped.
- Add `koi.route: "port"` (or `koi.https: "false"`) if you want discovery and direct `<server>.internal:<port>` access without a `:443` route.

### `network_mode: host` containers (Home Assistant, Jellyfin)

Docker reports no `PublicPort` entries for `network_mode: host` containers, so Koi's OCI watcher emits no offers for them. Map them directly with `koi map`:

```bash
koi map homeassistant 8123
koi map jellyfin 8096
```

### Remote LAN devices and NAS boxes

`koi map` accepts both loopback ports and remote LAN `IP:port` socket addresses. You can front a NAS or LAN appliance that cannot run Koi with trusted HTTPS from any Koi machine:

```bash
# Proxy https://nas.<server>.internal -> http://192.168.1.50:5000
koi map nas 192.168.1.50:5000

# Or publish a DNS-only A record without proxying
koi dns-put nas.internal A 192.168.1.50
```

### WebSockets and self-signed HTTPS upstreams

- WebSockets (Home Assistant, Grafana Live, Jellyfin): supported transparently. Koi's `:443` front-door (`TlsFrontDoor`) is a Layer-4 TLS-terminating TCP tunnel that forwards decrypted bytes bidirectionally without rewriting HTTP headers.
- Self-signed HTTPS upstreams (such as Proxmox on `:8006` or Synology HTTPS on `:5001`): not supported on `:443` in `2.2.0` because `TlsFrontDoor` connects to upstreams over plain TCP. Map plain-HTTP ports or terminate upstream TLS behind another proxy.

## Clean uninstall and phone cleanup

On each Koi host:

```bash
koi uninstall --machine --suffix internal
sudo koi uninstall --machine --apply --suffix internal
```

On enrolled phones or tablets, remove the profile manually (iOS: Settings, General, VPN & Device Management; Android: Settings, Security, Encryption & credentials, User credentials) and remove any `.internal` forwarding rule you added to Pi-hole, AdGuard, or your router.

## Manage membership from the terminal

Run on the intended local daemon. Keep recovery words and invitations private.
Save the sheet on encrypted storage, verify the fingerprint and review eligible
addresses before admitting a machine. Use a full key ID for ambiguous names.

    koi space status --json
    koi space create Home --suffix internal --save-recovery-words /root/home.words
    koi space eligible
    koi space admit 192.0.2.5:5642
    koi space peers
    koi space promote server
    koi space remove server

Removal previews the impact. Add --apply only after review. For manual enrollment
run koi space invite on a keeper and koi space join JOIN_STRING on the other host.
Use koi space trust-network only on a known network.

### A notebook on a familiar wired network

Check the profile and onboarding decision separately with **koi space status --json**.
A portable machine without a zone can report **unknown** even over Ethernet.
An Ethernet cable and a private gateway address are common in offices, hotels
and homes. A notebook can move between all three without changing either.

| Evidence | Onboarding decision |
| --- | --- |
| No explicit zone on the notebook, no saved gateway | Paused |
| Explicit public zone, even with a matching gateway | Paused |
| Matching saved gateway without a public zone | Allowed by the network check, with the configured onboarding mode still in effect |
| Saved gateways exist, current gateway differs or cannot be resolved | Paused even if the new network reports private |

Use an explicit private zone only when it describes the network connection
itself. Avoid changing a firewall zone just to turn on discovery.
Compare the gateway fingerprint with a known local machine on the same LAN.
On a network you administer, **koi space trust-network** records that gateway on
this machine. Recheck **is_home_safe** after the posture refresh. Changing to
a different gateway pauses onboarding until explicitly approved. Never approve
a hotel, public or shared gateway just to get discovery working. An explicit public zone
always pauses onboarding, even with a matching pin. [ARP can be spoofed](https://www.rfc-editor.org/rfc/rfc5227#section-5), so
the fingerprint is only an onboarding signal. Keep member authentication and
invite confirmation enabled.

### GNU Guix

Install the release module from **packaging/guix/koi.scm** at /etc/koi/koi.scm.
Use a verified static executable, keep private state outside the store and
include the module from your operating-system file.

    (include "/etc/koi/koi.scm")
    (define koi (koi-package (local-file "/etc/koi/koi") "2.2.1"))
    (define koi-shepherd (koi-service koi))

Add `koi` and `nss-certs` to the system packages and `koi-shepherd` to services.
When upgrading, remove the old third certificate argument to `koi-package`.
Review and activate the system with `guix system reconfigure`. If upgrading a
running service, use `herd restart koi`. Check `herd status koi` and a peer's
HTTPS address. The service supplies `/etc/ssl/certs` from the system profile
plus the managed Web Root. Joining or leaving needs no further reconfigure.
See [machine trust](GUIDE.md#nixos-hosts-activation) for migration details.

## When an address or machine name changes

Koi follows host announcements outside a space. In Certmesh the machine key ties a peer to its signed roster entry. A normal move or rename does not require another invitation. Signed name changes still follow the space's approval settings. Use the current roster name once approved.

For a missing peer, compare `koi ask machines` and `koi ask links` by machine key. An advertised service can appear in `koi explain` while the link reconnects. Look for a joined link with a proven address before expecting its machine records in `koi ask dns_records`. Check the OS resolver separately. Static entries in other tools, including SSH host configuration, can outlive a DHCP lease. Preserve their identity checks when updating the destination.
