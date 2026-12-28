# Operating Koi 2.0

## Verify before installation

For a signed distribution, put `CHECKSUMS.txt`, its detached `CHECKSUMS.txt.sig` and only the assets you need in a new directory. Obtain the verifier and signers file independently. Confirm the release key fingerprint with the operator over a separate trusted channel. A key supplied only by the download is insufficient. Rehearsals have no production signature.

With Python 3.11+ and OpenSSH supporting `ssh-keygen -Y`:

```sh
python3 -B packaging/verify.py /media/release /trusted/koi-allowed-signers
```

The verifier checks the exact manifest bytes, requires the `koi-release` identity and `koi-release-v1` namespace, and hashes each supplied asset. Check the intended version and platform too. An authentic older version can still be replayed. Tagged releases also publish GitHub SLSA Build Level 3 provenance attestations (`gh attestation verify <asset> --owner sylin-org`), and release archives are built deterministically from `SOURCE_DATE_EPOCH`. Windows Authenticode and macOS Developer ID are separate checks. Skip installation if required signatures or verification inputs are missing.

## Standard and hardened machine services

| Choice | Result |
| --- | --- |
| `install --machine` | Local Operator access by default. Only for a host where all such callers are trusted. |
| `install --machine --require-token` | Require a rotating bearer for the Operator API. |
| `install --machine --seal-keys` | Protect the journal at rest with an OS credential. |
| `install --machine --hardened` | Both protections, without relaxed onboarding. Enroll an authenticator separately. |

These protection flags are for the Windows task and systemd machine installers. Check systemd credential support before opting in. Unsupported sealing fails rather than writing an unprotected journal. The service profile is independent of OS user accounts. It grants no application Mesh privileges.

Preview the exact options first. Run the apply step from a staged binary or the package executable as Administrator or root.

```sh
./koi install --machine --hardened
sudo ./koi install --machine --hardened --apply
sudo env KOI_DATA_DIR=/var/lib/koi /usr/local/bin/koi status
```

For native packages substitute `/usr/bin/koi`. Windows administrators can set `$env:KOI_DATA_DIR = 'C:\ProgramData\Koi'` in their elevated shell. The CLI uses the matching numeric loopback listener. For the Operator UI open `http://127.0.0.1:5641/ui` locally and unlock with the contents of `operator-127.0.0.1-5641.token` from the private data directory. Never put that value in a URL, ticket or command argument. Every daemon start rotates it. Review integration access before enabling this profile. An existing client using the unauthenticated Operator API needs a trusted way to read the current token.

Service registration can finish before the listener is ready. Allow a short startup interval and retry a refused connection. After a restart, check that unauthenticated `GET /v1/status` fails and the authorized CLI succeeds. Inspect the key sealing field and filesystem permissions. The `require-operator-token` marker persists on reinstall. Omitting flags does not remove a marker or an existing sealing credential. Never discard the OS key to switch modes. For a deliberate token reset, stop the service, back up the directory privately and review the unit or task. Remove only that marker and the stale Operator token, reinstall with your intended flags and verify the effective access policy. Keep OS-backed sealing intact.

## Operator and application policy

Keep the recovery sheet offline. On a signing machine select **Settings → Trust & recovery → Set up authenticator**. Scan and confirm privately. Verify a reviewed action requires a fresh code. Enrollment remains optional and belongs to the operator. Koi supplies machine identity on the authenticated member path. Applications decide permissions. Ordinary HTTPS callers can reach a mapped service without a machine proof. Read **SECURITY.md** before exposing an upstream or running untrusted containers.

## Recovery and removal

1. Before a change record the running revision, service settings, existing trust fingerprints, DNS and firewall state. Quiesce changes. While the service is stopped, make a restricted backup of the entire data directory and retain the matching binary and original OS credential context. A sealed journal alone is not a portable backup. Store recovery words separately.
2. If the keeper is lost, isolate it. On a remaining trusted machine use Trust & recovery with the saved words. Check the new epoch and keeper/operator duties, restart and confirm they persist. Compare `koi ask machines` and `koi ask links` independently. Recovery cannot recreate a lost Web Root private key. Keep the former keeper offline until its authority is reconciled. If the sheet leaked, start a clean space and replace trust.
3. For a planned retirement remove the member on a remaining operator first. On the retiring machine use `koi uninstall --machine --suffix internal`, substitute the actual suffix, then repeat elevated with `--apply`. Check the exit status, retained resources, failures, listeners, service registration, firewall, trust fingerprint, resolver and managed hosts entries against your baseline. Review private retained state before disposal. Remove a native package with its manager only after removing the service. Delete a standalone executable only after verifying its identity and path. Uninstallation cannot revoke CA trust on other devices.

## Declarative drop-in routes, observability, and systemd integration

- **Declarative static drop-ins:** Place regular (non-symlink, `<= 64 KiB`) `.json`, `.conf`, or `.toml` files under `<data_dir>/routes.d/` (for example `name = "grafana"`, `port = 3000`, `exposure = "lan"`, optional `scheme = "h2"` for per-SNI HTTP/2 ALPN passthrough). Koi watches up to 128 matching files under owner `dropin`. Invalid or unreadable declarations lose their offers. Valid entries from a partial scan remain visible with unavailable coverage. A failed directory scan withdraws the inventory with unavailable coverage. Koi retries after 15 seconds or on a new notification.
- **Observability & supervisor heartbeats:** Scrape `GET /metrics` for OpenMetrics counters alongside `GET /v1/status` JSON counters. On Unix systems with `$NOTIFY_SOCKET` / `$WATCHDOG_USEC`, Koi emits `READY=1`, periodic `WATCHDOG=1`, and `STOPPING=1` notifications and shares a 12-second shutdown deadline across listeners, watchers, membership and networking. Check logs for timed-out owners. Generated systemd and NixOS units set `MALLOC_ARENA_MAX=2` and `TimeoutStopSec=15`.
- Authenticated `koi-peer/2` links carry route announcements and withdrawals across subnets without mDNS. The daemon requires mutual roster membership and hybrid post-quantum key exchange on `koi-mesh/2` for `koi call` and `koi tunnel`. Signed tag ACL evaluation (`MeshAclPolicy`) and M-of-N keeper quorum signatures are library primitives in `koi-roster`. Daemon connections and governance do not enforce these policies.
- Delegation and reclaim authenticate the expected keeper. The recipient stages a fresh local ML-DSA-65 key and co-signs the next roster. The holder commits that roster and clears its old key in one journal update before distributing the proof. A lost reply can delay activation until sync. Check both machines before retrying and use the offline recovery sheet if the new holder is unreachable.
- Keep a keeper reachable for automatic 24-hour renewal of 48-hour machine authorities. Signed roster removal closes authenticated `koi-peer/2` and `koi-mesh/2` connections as soon as a node adopts the removal. Browsers do not verify the roster. A removed member can still use its name-constrained machine authority until expiry, at most 48 hours from issuance. Older certificates retain their original expiry. A compromised keeper with the suffix signing key requires replacement of the trusted CA.
- Use `koi recover --words-file sheet.txt --rotate-recovery` only when replacing recovery material. Save the returned 24 words offline. Peers adopting the checkpoint reject the previous sheet.
- **Post-quantum transport & compliance visibility:** Koi-to-Koi links (`koi-peer/2`, `koi-mesh/2`) enforce hybrid ML-KEM key exchange (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) with zero classical downgrade, while local HTTPS rotates certificates atomically in memory without dropping connections and prefers hybrid ML-KEM with graceful classical fallback for older clients. Inspect live posture via **Network → Quantum & CBOM**, `koi explain --check`, `GET /metrics` (`koi_tls_handshakes_total{kx=...}`), `GET /v1/crypto/posture`, or export a CycloneDX 1.6 CBOM from `GET /v1/crypto/cbom`.
