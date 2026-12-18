# Owner's kit: row 0.9 and Gate 8 on the OPNsense gateway

Phase 8 (guests and appliances) was proved on a Linux container standing in
for the gateway: `sh scripts/lab/certmesh-guests.sh`, with lego as the ACME
client, unbound as the resolver and nginx as the admin page. Every Gate 8
line is recorded there as "passed on the stand-in; open on the gateway". This
kit is for the real gateway. Nothing in it has been run on OPNsense. Record
each answer in the evidence ledger (`docs/plans/certmesh-roster-evidence.md`,
Phase 8). Tick a Gate 8 line only after it passes here.

The gateway is a guest: it runs no Koi. Koi gives it a name, an address in the
roster, and a certificate that one member issues over ACME at the role name
`acme.<suffix>`. The examples use the suffix `home.internal`, the guest name
`gw`, and members `nas` and `pc`. Use your own.

## What you need

- A mesh with the web branch, an operator computer (the one that founded,
  or one added as an operator), and at least two members that serve (not
  client-only).
- The gateway's LAN address, which must not change. Its ACME challenges
  are checked at this address, not at a name.
- OPNsense with the `os-acme-client` plugin (Services > ACME Client).
- A shell on the gateway (console or SSH) for the 0.9 checks that the web UI
  does not show.

## Part A: on the mesh (the operator computer)

1. Choose the member that issues to guests, and give it the duty (one
   approval):

       koi certmesh guest issuer nas

2. Choose the member (or members) the gateway's resolver forwards the suffix
   to, and mark it (one approval):

       koi certmesh guest lan-names nas

   Every member's Koi DNS already answers the mesh names. The duty only
   records which ones the gateway asks.
3. On the issuer, open the guest port in its firewall for the LAN. Koi does
   not do this. The standard port is TCP 5644 (`guest_port` in the config,
   `--guest-port`, `KOI_GUEST_PORT`). Check that it listens:

       koi certmesh web status     # guest_issuer: true, guest_directory: https://acme.home.internal:5644/acme/directory

4. Add the gateway as an ACME guest (one approval, the budget's one
   approval):

       koi certmesh guest add gw 192.168.1.1

5. Ask for its binding. It is shown once, admits one account for `gw` only,
   once, and expires after an hour:

       koi --json certmesh guest binding gw

   The answer carries `root` (PEM), `directory`, `eab_kid` and `eab_hmac_key`.
   Keep it open for Part B. Do not save it.

## Part B: row 0.9, answered on the gateway

Record each answer, including "no" and "unknown".

1. **Import a root.** System > Trust > Authorities > Add. Method: "Import an
   existing Certificate Authority". Paste `root` from the binding. Record:
   - whether the gateway's own outbound connections now trust it. From the
     shell: `curl -sS https://acme.home.internal:5644/acme/directory`. It
     should print the directory with no certificate error. If it errors,
     record the error and whether the system trust store
     (`/usr/local/etc/ssl/cert.pem`) holds the root after the import, and
     what makes it hold it (a setting under System > Trust > Settings, or
     `configctl system trust configure`).
2. **Its own outbound connections.** From the shell, record what these
   print:
   - `drill acme.home.internal` and `drill gw.home.internal`. These need
     Part C step 1 first.
   - `curl -sS -o /dev/null -w '%{http_code}\n' https://acme.home.internal:5644/revocations.crl`
3. **ACME against a custom address with an external account binding.**
   Services > ACME Client:
   - Settings: enable the plugin. Set the renewal schedule's time.
   - Accounts > Add. ACME CA: "Custom CA URL". Paste `directory`. Paste
     `eab_kid` into the EAB key ID and `eab_hmac_key` into the EAB HMAC
     key. These are the budget's three pasted values.
   - Challenge Types > Add. Record which of these the plugin can complete
     unaided against Koi:
     - **http-01**: Koi connects to the gateway's roster address on port 80
       and asks for `/.well-known/acme-challenge/<token>` with Host
       `gw.home.internal`. The plugin's "OPNsense Web Service" method with
       its automatic port forward on the LAN interface is the first to try.
     - **dns-01**: Koi asks the gateway's roster address on port 53 for TXT
       `_acme-challenge.gw.home.internal`. That needs the gateway's Unbound
       to answer the value the client publishes. Record whether any of the
       plugin's DNS methods can publish into the gateway's own Unbound.
   - Certificates > Add. Common name `gw.home.internal`. Key length:
     **ec-256** (record whether RSA also works). Choose the account and the
     challenge type. Set **Renewal interval to 10 days**. A guest's
     certificate lasts 30 days, and the plugin's default of 60 days would let
     it expire.
   - Issue it. Record: the challenge used, the account key type (Koi accepts
     only ES256 accounts: record the error if the plugin makes an RSA
     account key), the certificate's lifetime as the gateway shows it, and
     the time it took.
4. **Fetch a revocation list.** From the shell:

       fetch -o /tmp/mesh.crl https://acme.home.internal:5644/revocations.crl
       openssl crl -inform DER -in /tmp/mesh.crl -noout -text

   Then System > Trust > Revocation > Add, "Import an existing Certificate
   Revocation List", for the authority from step 1. Paste the PEM from
   `openssl crl -inform DER -in /tmp/mesh.crl`. Record whether it imports,
   given that the list is signed by the suffix authority and not by the root
   you imported. Record which services use it (OpenVPN and IPsec client
   certificates may; the web UI does not). The certificates carry no CRL
   distribution point, so nothing fetches the list by itself. Record whether
   the gateway can fetch it on a schedule (a cron job under System >
   Settings > Cron, or none).

Row 0.9 then picks the challenge. Change `koi_certmesh::web::guests::POLICY`
if it offers only one, and the lifetime if the gateway renews on a slower
schedule.

## Part C: Gate 8, on the gateway

Line by line. Record what ran, where, and the result.

1. **The operator approves the guest, imports the root and pastes the
   address and binding; the gateway gets its certificate and its admin page
   validates in a member's browser.**
   - Services > Unbound DNS > Query Forwarding: add domain `home.internal`,
     server: the LAN-names holder's address, port 53. Unbound > Advanced:
     add `home.internal` to the private domains (rebind protection drops
     private answers otherwise). If DNSSEC is on, add it to the insecure
     domains.
   - Part B step 3 issues the certificate.
   - System > Settings > Administration > SSL Certificate: choose it. In the
     ACME certificate, add the automation "Restart OPNsense web UI".
   - On a member: open `https://gw.home.internal/` in Chrome or Edge and in
     Firefox. Record whether each validates with no warning. On Windows the
     name needs the row 0.7 name rule. Until then, record what resolves it.
2. **The gateway renews by itself at least once.** Leave it for the renewal
   interval (10 days), or press "Renew" once to see that the path works.
   Record the serial before and after (`openssl s_client -connect
   gw.home.internal:443 </dev/null | openssl x509 -noout -serial -dates`
   on a member) and the plugin's log (Services > ACME Client > Log Files).
3. **After the issuing duty moves to another member, the next renewal
   succeeds with no change on the gateway.**

       koi certmesh guest issuer pc

   Open the guest port on `pc` first. Change nothing on the gateway. Press
   "Renew", or wait for the schedule. Record the serial, and the issuer of
   the new certificate (`openssl x509 -noout -issuer`: "Koi guest authority
   pc.home.internal ...").
4. **A binding works once, expires, and cannot obtain another name.**
   - Get a binding for a second ACME guest (`koi certmesh guest add test
     <address>`, `koi --json certmesh guest binding test`). Use it in a
     second account on the gateway: it registers. Use the same values in a
     third account: refused ("no such binding").
   - A new binding, used after an hour: refused.
   - A new binding for `test`, with a certificate for `gw.home.internal`:
     the order is refused ("is not this guest's name").
   - Remove the extra accounts and `koi certmesh guest remove test` after.
5. **After a member is removed, the list the gateway fetches names that
   member's authority, and the result says which gateway services act on
   it.** Remove a member that served (a test member), then repeat Part B
   step 4. Find its machine authority's serial (from `koi certmesh web
   revocations` on the operator computer, or its chain before removal) in
   the list. Record which services act on the list. If the removed member
   had issued to guests, also record that a certificate its guest
   authority signed still validates on the gateway until the list is
   imported (hostile case W7's recorded limit).
6. **A device without Koi that uses the gateway's resolver resolves a mesh
   name.** A phone or laptop without Koi, with the gateway as its DNS (DHCP
   default): `nslookup nas.home.internal`, `nslookup gw.home.internal`, and
   `nslookup acme.home.internal` (it should give the issuer's address).
7. **The signing-request route and the bundle route each complete.**
   - Signing request: `koi certmesh guest add printer <address> --route
     signing-request`, then make a request on the device (or `openssl req
     -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout p.key -subj
     /CN=printer.home.internal -out p.csr`), then `koi certmesh guest sign
     printer p.csr --out printer.pem` on the operator computer. Install it.
     It is valid for 90 days, and a person renews it.
   - Bundle: `koi certmesh guest add camera <address> --route bundle`,
     then `koi certmesh guest bundle camera ./camera`. Move `key.pem` and
     `chain.pem` to the device and delete them here. Check that the
     certificate's subject carries the label "Koi bundle: the key was made
     by Koi and crossed once (weakest route)", and that `koi certmesh guest
     list` shows the route as the weakest.
   - A member's browser validates each device.
8. **The guide lists every step done by hand on the appliance.** Compare
   what you did on the gateway with this list. Record any step that is
   missing here, and add it.

## The steps done by hand on the appliance

These are the steps the stand-in needed (`certmesh-guests.sh` prints them as
line 8), mapped to OPNsense:

1. Import the mesh's web root (System > Trust > Authorities). This is the
   one import.
2. In the ACME client, paste the directory URL, the EAB key ID and the EAB
   HMAC key, and give the guest's name as the common name. These are the
   three pasted values.
3. Choose the challenge type and its service (port forward for http-01).
4. Select the certificate for the admin page, and the automation that
   restarts the web UI after renewal.
5. Set the renewal interval below the certificate's 30 days (10 days).
6. Forward the suffix to the LAN-names holder in Unbound, and allow its
   private answers.
7. Import the revocation list (System > Trust > Revocation), and repeat
   after each removal. The stand-in fetched it by hand too. Nothing fetches
   it by itself.

Steps 1 to 4 are the budget ("one approval, one import and three pasted
values") plus what any ACME client needs. Steps 5 to 7 are the appliance's own
settings, made once.

## Clean-up after the trial

On the gateway, remove the test ACME accounts and certificates, the
imported CRL if not wanted, and the forward if the mesh is not kept. On the
mesh: `koi certmesh guest remove gw` (and `test`, `printer`, `camera`).
Removing a guest narrows the issuer's authority and revokes the old one.
