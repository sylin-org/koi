# Adapter contracts and verification

This is the implementation companion to the [architecture overview](../ARCHITECTURE.md). The A numbers refer to the assessment at revision `295f87e8`. They identify the behavior a future change must preserve.

## Installation and ownership (A01–A05)

1. The CLI translates flags into `lifecycle::Options`. The adapter supplies its installer kind and default layout. [Resolution](../../crates/koi/src/platform/lifecycle.rs) derives the source placement, destination paths, existing protections, supported mode and native definition. User paths must resolve before apply. A serialized `InstallPlan` is display data and cannot authorize writes.
2. Apply requires the resolved object, elevation where appropriate and an unchanged resolution. It checks native prerequisites and managed destinations before persisting protection. The CLI supplies the Certmesh legacy-state check as a callback so platform code never opens a membership journal. Retry preserves previously provisioned protection. A non-elevated machine preview can lack access to saved settings. Review the elevated preview before applying.
3. The adapter owns native mechanics such as stop order, executable mode, labels, reload and activation. Registration consumes the resolved definition. File registrations are checked again after apply. Task Scheduler is checked against the planned action. A supervisor accepting a command or reporting a running job does not establish application health. Check `koi status` separately.
4. Removal checks the executable and registration before stopping the service. A required failure blocks dependent removals. Independent effects can produce a mixed `Cleanup` report. The CLI prints each outcome and exits unsuccessfully on failure. A precondition failure stops the operation directly. The data directory, journal and protection material survive ordinary uninstall.

| Installer | Machine installation | User installation |
| --- | --- | --- |
| Mutable systemd | Package in place or standalone. Token and sealing supported. Dedicated account is manual. | User systemd unit |
| Immutable systemd | Writable location chosen by host probe. Standard OSTree aliases resolve to the fixed destinations under `/var/usrlocal` or `/var/opt` before ownership checks. Same protection and account policy. SELinux labeling failures propagate. | User systemd unit |
| OpenRC and runit | Same package and standalone decision as mutable systemd. Each supplies its own script and supervisor commands. | Copy executable, show manual command |
| FreeBSD | rc.d registration and sysrc | Copy executable, show manual command |
| NixOS | Managed module, configuration import and rebuild | User systemd unit |
| Guix | External system configuration and Shepherd | Unsupported |
| Windows | SYSTEM startup task. Supports token and sealing. | Logon task |
| macOS | LaunchDaemon | LaunchAgent |

**Placement.** Only the exact `/usr/bin/koi` input selects the package on eligible Linux hosts. This convention does not query the package manager. Another input selects a fixed standalone destination. The other location must be absent. Neither a download location nor a matching file name authorizes arbitrary privileged service paths.

**Claims.** A copied executable and generated registration have separate SHA-256 receipts in the scope's state directory. A managed file must be at the adapter's expected path. The OpenRC binary receipt keeps its earlier name. Replacement stages complete bytes, records the previous and intended hashes, replaces the file atomically, verifies it and commits the new hash. Restarting after interruption can recognize either state. There is no rollback copy. An already installed source used in place gains no new receipt. Receipts are ownership checks and require protected state. They do not authenticate a release.

**Native exceptions.** macOS checks known plist variants and a binary receipt. Windows checks the exact root task action. Windows and systemd leave executable removal to the operator. Other file adapters may remove verified copies. runit validates the link target and leaves nonempty directories intact. NixOS edits a recognized import and preserves unrelated configuration. Firewall rules need their own evidence, such as a managed label or a scoped firewalld port receipt. Review older shared rules separately. See [migration](../MIGRATION.md#choose-one-executable-owner).

**Failure and recovery.** Multiple OS actions are not one atomic transaction. Correct the failed prerequisite and retry with the same source and options. Keep the state and receipts together. If the service has been stopped, check the native registration and running process after retry. Never reconstruct a receipt from an unknown file.

## Observation and execution boundaries

| Finding | Owner | Behavior to preserve |
| --- | --- | --- |
| A06 | [Wire fixture](../spec/conformance/member.json) and public clients | Rust, Python, Go, Node and npm exercise the same valid and malformed handoffs. Check the exported parser and shipped npm code. |
| A07 | [Drop-in acquisition](../../crates/koi/src/workloads/dropin.rs), OCI and kernel intent | Publish valid declarations and coverage in one turn. Invalid entries withdraw their prior offers. Incomplete scans are unavailable. A rejected publication must be reported and retried. Confirmed empty inventory is distinct from scan failure. |
| A08 | [Bridge owner](../../crates/koi/src/surfaces/cli/bridge.rs) | Distinguish unsupported, successful enumeration and errors. Suspend listeners on failure. A changed interface at a reused address requires rebinding. |
| A09 | Platform DNS method and anchor retirement | The resolver method determines the reload audit. Display text never selects work. Native adapters check exact anchors or store receipts. Preserve pending reloads across retries and restarts. |
| A10 | [Daemon shutdown](../../crates/koi/src/surfaces/cli/serve.rs) | Drain listeners and watchers concurrently for up to five seconds. Membership has until second ten, network until second twelve. Report overdue owners. This leaves three seconds under the generated systemd stop limit. |
| A11 | [Persistence tests](../../crates/koi/tests/persistence.rs) | A rejected write cannot advance visible state or revision, leak into the next commit or surface after restart. Keep route, DNS and view storage domain-specific. |
| A12 | [Authenticated UI transport](../../crates/koi/assets/ui/transport.js) | Count encoded bytes per event, including delimiters. Cap at 4 MiB. Split UTF-8 and CRLF boundaries, large batches of small events, oversize recovery and cancellation are separate cases. |
| A13 | [Target check](../../packaging/check_targets.py) | Compare the release build matrix with archive targets and the launcher's actual target map. Published checksum pins are specific to a release. Generate them only from verified release assets. |

## Extending an adapter

Add a native implementation and explicit supported modes. Use the common argument builder, resolved paths and registration checks. Define ownership for every resource an adapter can remove. Exercise both scopes, failed activation, retry, edited files, repeat removal and preservation of independent files. Add new capabilities to the shared contract when another implementation actually needs the decision.

Run the workspace tests, strict Clippy, the SDK fixture suites, UI tests and release target check. To run the Linux installer contract, supply a Linux executable compatible with the Debian Bookworm test image. The harness streams just the executable and the test into a disposable Docker container. It records supervisor commands, injects a failure and checks retry, preview parity, managed removal and foreign files.

```sh
python3 -B tests/conformance/linux_install.py target/debug/koi
```

For native acceptance use a disposable host with the target supervisor. Compare the elevated preview with the installed definition, inspect process identity and arguments, restart after an upgrade, test a failed activation and verify removal twice. Repeat with a modified registration, an unrelated file and a package-managed executable. Inspect firewall, DNS, trust and retained state separately. Recording commands can test sequencing and refusal. Only native runs establish supervisor behavior.
