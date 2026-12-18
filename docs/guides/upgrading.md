# Upgrade and migration

Upgrade a known artifact while preserving the installed service, application
access and any certificate identity. The [release-readiness page](../launch/README.md)
names the supported destination and its migration evidence.

Stable 0.9.0 and prerelease 1.0.0-rc.2 are published. Source 1.0.0-dev.0 is
development, not a replacement release candidate. A new source commit or passing
CI is not an instruction to replace an installed service.

## Establish the starting point

Record the CLI version and the installed service's executable/version separately:

```sh
koi version
koi status
curl -fsS http://127.0.0.1:5641/v1/runtime/status
```

Record the data root, durable configuration, native service definition, runtime
account/socket, Koi-owned firewall policy and a known application's second-client
result. Preserve the current artifact and checksum for restoration.

Read the destination's release notes and migration instructions. In their
absence, a development installation is an explicit evaluation with its own
rollback plan, not a routine upgrade.

## Back up before changing state

Current source removes the earlier Certmesh (online CA, enrollment, mTLS, ACME,
backup and restore) with no migration. It does not read, convert or detect an
earlier mesh's state. If you operate an earlier mesh and may return to that
release, take its backup with that release before replacing it. The new
Certmesh is an operator-signed roster
([ADR-048](../adr/048-certmesh-signed-roster.md), [Certmesh](certmesh.md)):
found a new mesh and add each machine again.

For a consistent whole-state copy, stop the daemon through its native manager
and preserve the actual data directory and relevant service/configuration/policy.
Default roots are /var/lib/koi on Linux, /Library/Application Support/koi on macOS
and %ProgramData%\koi on Windows. KOI_DATA_DIR may override them.
Protect private keys and backups with appropriate permissions.

## Replace through the owning installer

Download the chosen release archive and verify its checksum/provenance.
Bootstrap scripts default to stable unless KOI_VERSION is supplied. npm is not
an available installation path.

For installed services, run the selected binary's supported koi install recipe
with required platform elevation. Preserve explicit local-operator and runtime
settings: `koi install` records the account that runs it (the `sudo` caller)
as the local operator unless `--operator` names another, so pass the same
`--operator` again when you upgrade. Current transactional recipes verify replacement and restore the
previous state on a failed operation; interrupted operations recover through the
installer. Inspect the result instead of deleting recovery files by hand.

For a foreground process, stop it, preserve state and the old binary, then launch
the chosen replacement with the intended configuration. Do not run both against
the same state or LAN identity.

## Compatibility checks for current source

| Area | Required review |
| --- | --- |
| Standalone/client behavior | Normal commands use the installed service; standalone operation is explicit and refuses an existing local owner |
| Status/catalog/UI | Rebuild consumers against current schemas and observed-state semantics; stale/unavailable is not empty success |
| Proxy certificates | Explicit overrides belong under proxy-certs/<entry-name>; otherwise the proxy serves a self-signed certificate |
| Certmesh | The old `koi certmesh` commands and `/v1/certmesh` routes, the mTLS listener, the network ACME server, `koi trust export --ca` and `koi trust diagnose` are gone, and so are `--no-acme`, `--mtls-port` and `--no-mgmt-mcp` with their environment variables and config keys. The new, provisional `koi certmesh` commands and `/v1/certmesh` routes, with `--no-certmesh`, `--peer-port`, `--peer-bind`, `--acme-port` (now Certmesh's local ACME, on loopback) and `--guest-port`, hold an operator-signed roster ([certmesh guide](certmesh.md)); nothing from the old surface carries over |
| Embedded mode | The `koi-embedded` crate is deleted with no replacement; applications use the API ([ADR-049](../adr/049-koi-runs-only-as-a-service.md)) |

## Older installations and consumers

The following are migration facts for installations that still depend on older
contracts, not an implementation campaign or a claim of current acceptance.

- **Removed interfaces:** stub runtime backend names are not current supported
  interfaces; supported backend names are auto, docker and podman.
- **Remote reads:** current authorization distinguishes loopback from remote or
  unknown peers. DNS inventory needs appropriate remote credentials. UDP reads
  require authentication.
- **UDP exposure:** loopback is the default. Non-loopback binding or destinations
  require the explicit remote option. Recheck existing consumers' lease and token
  handling.
For Rust or cross-language consumers, compile/run meaningful integration tests
against the selected version. The [HTTP API](../reference/http-api.md) defines current interfaces.

## Verify the result or restore

After replacement:

```sh
koi status
curl -fsS http://127.0.0.1:5641/v1/runtime/status
koi mdns discover _http._tcp
koi health status
```

Verify the installed executable identity, not just the CLI on PATH.
Repeat the [second-client application and lifecycle checks](../../CONTAINERS.md)
for the actual workload. If using TLS, verify the intended browser/runtime,
certificate SAN/chain/expiry and renewal/recovery.

A passing healthz response does not prove these outcomes. If a required result
fails, follow the destination's documented restoration procedure using the
preserved artifact and state; record both the failure and restoration result.

Uninstall is not required for routine upgrades. Factory reset is a
destructive operation, not a rollback tool.
