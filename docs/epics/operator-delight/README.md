# Operator delight · Koi

Companion to the S² and Koi [operator delight epic](https://github.com/sylin-org/s2/tree/main/docs/epics/operator-delight). In adjacent local checkouts use `s2/docs/epics/operator-delight/` in the S² repository. It owns FINDINGS.md, WORK_PACKAGES.md, ACCEPTANCE.md and the sole LEDGER.md. Report additional live findings there.

## OD8 · Know whether I can rely on my peers

The baseline CLI could skip a failed link read, omit peers without addresses and miss joined peers lacking proof. MCP turned a failed read into an empty set and always returned ok. Seven installed doctors exited zero. Five reported link warnings and one inactive trust. Four 2.0.0 clients did not accept the newer JSON flag. Three 2.2.1 clients did.

- Share the link assessment for the CLI, `koi_doctor` and `koi://doctor`. Count each visible row once. Keep missing, incomplete and empty observations distinct. Never recover hidden fields by retrying with wider privileges.
- Report actionable degraded or incomplete status for pending, unreachable, unresolved and unproven links. Separate inactive space from a failed trust check. Show client/daemon version context. Keep critical errors nonzero and ordinary warnings visible to machines.
- Use installed identity and a real daemon. Compare actual link states with every surface under the same caller. Observe a second real state if available. Do not change trust for a health check. Never record peer identities or credentials in a work log.
- Run the full repository gate, verify the installed artifact and record any unsupported journey in the shared ledger. No synthetic acceptance, side installations, version bumps or release actions.

## Managed upgrades and live evidence

- Install the replacement atomically before restarting a runit, NixOS or FreeBSD service. Validate the actual executable and supervisor after the upgrade. On Guix use `packaging/guix/koi.scm` with the active channel revision and a single Shepherd service. An imperative second installation is refused.
- Check the Linux release for a dynamic interpreter and verify startup before switching. A failed replacement on Void required native recovery. The corrected upgrade succeeded and the Guix generation was activated with the matching revision.
- 2026-12-27 · OD8 awaits review. Seven live installations agreed across CLI, MCP tool and resource. Five reported outstanding peer issues, one inactive membership and one healthy inventory. No membership or access changes. See D17–18, D21–22, D25 and D27 in the shared register for evidence and recovery details. The joint release gate remains open.

## OD8 · Follow the machine through network changes

Treat DHCP renewals and hostname changes as ordinary operation. The failed lab connection was a stale external SSH entry. Koi already held the peer's new verified address.

- Outside a space, follow the host's reported name and network announcements. Refresh the onboarding advertisement on a name-only change, even when the address is unchanged. Only advertise under the existing network policy.
- In a space, look up a member by the machine key in the current signed roster. Refresh its DNS aliases and fenced hosts entries from the current joined, proven link. Withdraw stale addresses during reconnection. A reused name or IP cannot inherit membership.
- Present eligible service advertisements as discovery hints, including during reconnection. Prefer the address proven for the current key when multiple advertisements overlap. Keep the route and TLS checks on each member connection.
- A change to a signed DNS name still follows the space's rename policy. Preserve membership during review. Retire the previous alias after the new signed roster is adopted. Do not rewrite unrelated static SSH entries.

Check the same live peer across `koi ask machines`, `koi ask links`, `koi ask dns_records` and the OS resolver. Compare keys within the session only. Record aggregate counts. Exercise both a routine DHCP change and an actual hostname change when one occurs. Do not manufacture a new identity or accept an unverified key.

2026-12-27 · D33–D34. On one managed Linux installation, 20 unproven aliases were withdrawn from both Certmesh DNS and the managed hosts file. All 14 aliases for seven joined peers resolved correctly and all seven HTTPS requests passed certificate verification and returned 200. The signed roster keys and duties were unchanged. This initial deployment preceded the live rename and lease exercise below. See the shared ledger for exact scope.

### Live follow-up · 2026-12-27

- Outside CertMesh, a name-only change propagated to onboarding discovery. Three independent peers then observed the new name on a different DHCP lease. The host returned to its original name and native lease profile without restarting Koi. It was reachable immediately after restoration but went offline later. Follow up on physical link and power before assigning a cause.
- Inside CertMesh, a signed rename and its reversal retained the same key and duties. A real DHCP move and return on the original interface propagated to machine and service aliases. Verified HTTPS recovered automatically. Discovery led the authenticated link by roughly a minute during reconnection. Do not treat a fresh advertisement as proof.
- Upgraded the existing installations on 17 lab machines. On the 16 reachable members, all 240 directed alias observations resolved to the correct verified address. Zero unproven machine aliases. All 120 joined-peer HTTPS requests passed normal certificate verification and returned 200. Pending links are excluded. See D35–D36 in the shared register for remaining observations.

### D35 · Lease-change recovery · 2026-12-27

The moving daemon now consumes LAN changes in the peer reconnect loop. Linux and FreeBSD wake the existing selector from native routing events. Scheduled selection remains available as a fallback. Retire only links bound to the previous source and use the ordinary peer handshake to prove the new connection. Delayed teardown of an old generation cannot erase replacement gossip.

Repeated a real DHCP reassignment and return on the same Linux desktop with an unchanged Debian observer. At 250 ms sampling, the control took approximately 91.5 and 78.5 seconds from lease confirmation to verified HTTPS. The patched repeat took approximately 0.22 seconds in each direction. A separate 100 ms sampling run measured 0.22 and 0.17 seconds. All eight peer links followed the same machine key. Only the mover was upgraded. See D38 for a separate Windows controller trust-store gap.

### D35 and D38 · Fleet repeat and Windows trust · 2026-12-27

Windows now subscribes to IP Helper interface notifications. All three platforms retain scheduled reconciliation. Rebuilt locally and updated the 17 existing Unix installations and the Windows controller. Checked the live service, executable and signed membership separately. The only intentional key change was the clean Windows reinstall.

Delegated authority to the other keeper and verified its copy of the existing CA before removing the Windows installation. Retired the old machine key, paired the new installation, verified the original CA by DER digest and restored keeper, operator and LAN naming duties. The duties API accepts an optional `lan_names` on `POST /v1/certmesh/duties` with `keeper`. Including that field binds both choices to the member-duties approval. Omission preserves the keeper-only request.

The Windows machine root matched its receipt. The obsolete root was absent. Supplying the retired digest for the current certificate failed before any trust change. All eight HTTPS requests passed with native Windows trust. This exercised automatic installation after a wipe, not a positive in-place replacement of a conflicting root.

The independent observer recorded HTTPS recovery about 0.29 s after the new lease and 0.30 s after return at 250 ms sampling. All eight peers followed both moves using ordinary TLS verification. Windows was a peer. Its local Ethernet lease was left intact. The shared ledger records the directed checks, remaining pending links and operational findings.

### D39 and D40 · Restart and address ownership · 2026-12-27

An application persisted a temporary listener as an operator mapping. Stopping Koi first left that mapping on disk. Starting Koi alone restored a closed port. The application now publishes two leased offers. Koi projects the HTTPS routes and expires them if the application stops renewing. The operator store retains precedence for intentional mappings.

A separate intermittent outage affected a host with Ethernet and Wi-Fi on one LAN. The shared mDNS target could resolve to the other interface even while the authenticated link was stable. The selected HTTPS front door now publishes its own SRV target. The address agreement check still rejects mismatches. With the same receiver and both interfaces active, service address agreement, system DNS and trusted HTTPS passed 33 of 35 samples before the change and all 35 afterward. Eight independent peers verified the updated sender. Both restart orders and both cold starts passed on the patched pair. See the shared operator-delight ledger for the migration and full evidence.

### D41 · Retiring an orphaned space

The fleet rollout found a second space whose former keepers now used new identities. Eight receivers retained 24 excess service hints each. Address proof kept those hints out of peer DNS. After an approved reset, the eight machines joined the active space with fresh identities. All 17 rosters agreed, and every receiver had exactly three verified routes for each of its 16 peers.

Check the OS resolver and root stores separately from the live Koi view. A local-only machine with an empty route table still had the retired root, a managed hosts block and split DNS for the old suffix. These were removed without changing unrelated resolver configuration. The initial cleanup was manual. See the shared operator-delight ledger for the subsequent rollout and all-pairs verification.

#### Automatic cleanup and re-enrollment

Previously, the worker cleared its status without undoing the OS changes.
A node could also still have a current signed roster after losing its place in
that roster. A peer dropping a revoked connection could close before sending
the updated roster.

The writer now treats the local key's signed membership as authoritative.
A closing link makes a bounded attempt to deliver the signed removal.
The daemon tracks the managed DNS suffix alongside the staged public root,
checks ownership before deletion and retries incomplete cleanup. Missing
connectivity alone leaves trust intact. A machine that was offline during
revocation can [leave locally](../../GUIDE.md#leave-a-space-and-rejoin)
without resetting its service configuration. Transfer authority before
forgetting a machine key. Separate administrator-managed roots and system
generations remain under administrator control.

Live trials covered removal while connected, clean restart outside the
space, a disconnected local departure, fresh admission, native HTTPS and
authenticated application calls. Koi was deployed on 18 machines, including
32-bit Linux. See D41 in the cross-repository ledger for the measured results.

### D43 · Machine trust on NixOS and Guix

The old system generation pinned the Web Root across membership changes.
The [NixOS module](../../GUIDE.md#nixos-hosts-activation) and
[Guix service](../../HOMELAB.md#gnu-guix) now activate the distribution's
CA bundle under a root-owned runtime path. A single serialized writer
preserves the native baseline, appends the public root for the active space
and checks its exact certificate before retirement. Saving a new generation
is only needed to install or change the integration. Automatic membership
handling never runs a system rebuild.

Both systems passed keeper-initiated removal and a separate local departure.
On each departure the live bundle matched the native baseline and public
HTTPS remained available. Each fresh admission restored one managed root
without a certificate import or generation change.

### Native DNS after system activation

With automatic trust enabled, the elevated trust worker subscribes to the native hosts file before reconciling the current space. The subscription follows the file name across replacements. Each burst gets a 200 ms settling window, then the same worker compares the live file with the latest authorized records. Unchanged contents require no rewrite. A failed write retains the existing retry delay. A missing subscription triggers a bounded retry and a DNS check. Leaving the space drops the subscription.

A live NixOS switch replaced the file and a Guix reconfiguration rewrote it in place. Both removed Koi's managed entries. The observed gaps between samples with the block missing and restored were about 220 ms and 180 ms respectively. Both files matched their original digests, ownership and permissions afterward. Both services retained their process IDs through each activation. No repair command was used.

The fleet rollout exposed a FreeBSD difference. A nonrecursive kqueue watch on the directory missed in-place file writes. Koi now watches both the directory and the file on FreeBSD, then attaches to the current inode before rechecking. This uses the existing notify dependency directly on FreeBSD. In the quiet fleet, FreeBSD recovered after an in-place edit, a file replacement and another in-place edit. Both vnode watches remained attached.

All 18 machines recovered from two removals of the live managed block on the deployed builds. The original file digests and permissions matched after recovery and neither service restarted. The observed intervals were 200–310 ms on Linux, 241–246 ms on FreeBSD including replacement and approximately 1.0–1.2 seconds on Windows. These are observations of file restoration, not guarantees about client cache expiry.
