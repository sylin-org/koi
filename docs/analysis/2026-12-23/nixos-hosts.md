# NixOS hosts activation · 23 December 2026

The first fleet run of `koi explain --check` exposed a mismatch. Koi selected a remote HTTPS route and listed the expected DNS record. The NixOS resolver returned no address, so the CLI stopped before opening a connection.

## Why the retry reported success

The earlier adapter wrote `/var/lib/koi/hosts-extra` and ran `nixos-rebuild switch` when the file changed. The service could write the file, but the rebuild failed while trying to remount the Nix store. On the next attempt the input already matched. Koi skipped the rebuild and reported success. The periodic audit checked that same input, while `/etc/hosts` still pointed at the older generation.

The immediate recovery used a reviewed generation containing only the hosts changes and generated references to them. After activation, the same query resolved and passed TLS and HTTP.

## Ownership and recovery

NixOS already assembles static hosts entries from its configuration. Setting `environment.etc."hosts".mode` to `"0644"` makes activation copy that base to a regular file. Koi uses the existing managed block writer and audits the live file. This keeps discovery changes out of system configuration and leaves the daemon's capabilities unchanged.

An older generation can remain active during migration. If its symlinked hosts block matches, Koi can report success. If it differs, Koi reports the pending update and retries without writing to the store. See the [upgrade instructions](../../GUIDE.md#nixos-hosts-activation). Web Root installation remains a separate declarative operation.

## Evidence

The regression tests cover a current staging file with an obsolete active symlink, repeated attempts, removal, activation of a writable copy and preservation of administrative entries. A separate test checks the generated module and the audit path.

An offline Linux container ran the actual daemon with the NixOS adapter selected, a disposable space and a stand-in for the rebuild command. After publishing a route, the test replaced the live hosts contents with a fresh base containing an unrelated entry. With no further route event, Koi restored the block in 57 seconds. The native resolver returned the expected loopback address. Publishing the route and repairing drift triggered zero rebuilds. This exercise simulated the file replacement stage of NixOS activation.

## NixOS 26.11 pilot

The rendered module changed one setting. The preview retained the same static hosts entries, service permissions, firewall and trust configuration. After a dry activation, the pilot switched to that exact generation with the new executable. The generation supplied a root-owned regular file with mode `0644`. Koi restored the block and the complete file matched the manually repaired baseline byte for byte.

All 46 remote route names resolved to the selected addresses both immediately after startup and at 76 seconds. The generation, file modification time and contents stayed unchanged across the first audit. Ordinary HTTPS checks reached all 16 peers, including one expected redirect. The application retained its process and returned the expected Local, LAN and Mesh identities. No failure was injected on the live system.
