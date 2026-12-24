# Windows DNS and managed hosts · 23 December 2026

Two of 45 remote names returned an old IPv4 address through the Windows resolver. Both were application names on one peer. The managed hosts file still contained the old address. The peer's own Koi name, the route table and direct queries to Koi DNS agreed on the new address. Ordinary HTTPS timed out twice. Using the selected address with the original hostname and normal TLS verification returned HTTP 200.

The old installation recovered before the new build was installed. No trace identified the original failed write or the event that corrected it. The following failure modes were reproduced in isolation.

- A successful NRPT operation could hide a failed hosts update. A Windows reader denying write sharing reproduced a sharing violation on a disposable file. The new adapter reports failure until the lock is released and the update succeeds.
- After an earlier success, stale contents could persist indefinitely on a quiet LAN. A simulated clock now exercises restoration after 60 seconds without a route change. A separate test covers a 15-second retry with newer desired state. An unchanged audit invokes no platform configuration command.
- The old writer treated an unreadable UTF-8 file as empty and rewrote unrelated Windows line endings. The new writer checks input and block markers, checks again before writing, and verifies the result. Updates retain the existing file and its permissions. In-place writes cannot guarantee crash atomicity.

The [operator guide](../../GUIDE.md) explains how to compare both resolution paths. The periodic check covers the managed source file. It cannot establish that every OS resolver, user override or browser cache returns the intended answer.

## Live Windows check

The workstation alone received `41aebaae`. The original and replacement builds both resolved all 45 remote names correctly at the time of installation. After restart and again at 82 seconds, all 15 peer policy checks returned LAN over ordinary HTTPS and Mesh over verified calls. S² returned 16 distinct machine results including local. The NRPT rule identifier and all unrelated hosts content were preserved. The hosts file timestamp was unchanged between the two post-startup samples. The S² process changed separately between samples. No stale records were injected into the live machine.
