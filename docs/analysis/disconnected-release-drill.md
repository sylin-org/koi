# Disconnected release drill

Run both checks before tagging a release. Record the commit, build targets, OS versions, times, pass/fail outcomes and sanitized diagnostics. Keep recovery words, invitation strings, journals and credentials out of logs.

## Automated

With dependencies already cached, disconnect external networking and run from the workspace root.

```sh
cargo test --offline --locked -p koi --test operational_independence -- --nocapture
cargo test --offline --locked -p koi --lib stamps_keep_real_links_fresh
```

The first command uses two disposable nodes and loopback transport. It covers both join flows, app failure, route replacement, HTTPS, DNS, three scheduled eight-hour renewals, durable signed proof checks, simulated LAN selection, discovery address changes, fenced hosts reconciliation, route withdrawal on link loss, keeper loss, offline recovery, restart and removal. It uses a temporary HOME and the real OpenRC per-user file installer without starting an OS service. The second command checks freshness expiry after keeper loss. Both use time injection without changing system time.

## Two physical machines

Use disposable Linux systemd hosts named `keeper` and `worker` on a private switch with a known gateway and **no WAN**. Stage the same binaries, Python 3 and curl in advance. Use the CLIs from a separate staging path. Snapshot hosts, resolver settings, trust anchors, firewall and service state before installation. Run only against the disposable space.

1. **Install on both.** Preview `koi install --machine`, then run `sudo koi install --machine --apply` and `koi status`. Verify the expected build and only the intended LAN interface. Open `koi launch` locally. Check the gateway identity before trusting the network.
2. **Enroll.** On keeper create a space with suffix `internal`, record the 24 words offline and confirm the spot check. Invite worker from the machines view. Accept on worker if prompted. Compare `koi ask machines` and `koi ask links` on both. Require two listed members and a joined peer. Verify the Web Root and OS resolver state.
3. **Serve.** On worker run `python3 -m http.server 18080 --bind 127.0.0.1 --directory <empty-test-directory>`. In another terminal run `koi map demo 18080`. On keeper run `getent ahostsv4 demo.worker.internal`, `koi explain demo.worker.internal --json`, `koi explain --check demo.worker.internal` and `curl --noproxy '*' --fail https://demo.worker.internal/`. Require the expected IP, selected endpoint, trusted TLS and HTTP 200. Never bypass TLS checks.
4. **Renew.** Leave both online across the default 24-hour window. At hours 8, 16 and just after 24, repeat `koi ask links`, `koi ask attention` and the HTTPS checks. Do not change system clocks. Use the automated run for exact signed timestamps.
5. **Move.** Give worker a different DHCP lease on the same isolated LAN. Repeat the resolution and HTTPS checks after convergence. Inspect `grep -F demo.worker.internal /etc/hosts` on keeper. The old IP must disappear. A pending retry must clear.
6. **Recover.** Power off keeper. On worker use the local Trust & recovery view and the saved words to start a new epoch. Require keeper and operator duties. Run `sudo systemctl restart koi`. Confirm the same machine identity, new epoch and operator authority, `koi routes` and local HTTPS via `curl --noproxy '*' --fail https://demo.worker.internal/`. Recovery does not recreate a lost Web Root private key.
7. **Remove.** Run `koi unmap demo` and stop the temporary app. Keep the former keeper isolated while cleaning it up. On each machine run `sudo koi uninstall --machine --apply --suffix internal`. Review every warning. Compare trust, DNS, hosts, listeners, service registration and firewall to the baseline. No unrelated entry should change. Keep the retained state private and dispose of the test machines and test sheet securely.

Any unexplained discrepancy blocks the tag. Record physical results separately from loopback results.
