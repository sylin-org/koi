# Install, inspect and remove CA roots

Use koi trust when the intended client must trust a known private CA. It installs
a PEM root in the OS store and tracks the roots it installed.
Some browsers and language runtimes use separate root sources; test each actual
client. Root installation proves neither URL/SAN match, expiry nor app access.

Install/remove act locally and require platform elevation; they do not use the
daemon token. Verify the root's identity and trusted distribution path before
installation.

## Trust an arbitrary CA root

`koi trust install` takes a path to a PEM-encoded CA certificate and adds it to the
OS trust store:

```sh
# Trust a step-ca root in the OS store (verify the intended browser/runtime separately).
sudo koi trust install ./step-ca-root.pem
```

```console
Installed CA "koi-step-ca-root" (sha256: 9f86d081884c7d65...)
The OS trust store now trusts certificates signed by this root.
```

It validates the input before touching the store: the file must be a real X.509
certificate **and** carry the CA basic constraint. A server/leaf certificate is
rejected so you can't accidentally install the wrong PEM as a root:

```console
$ koi trust install ./server-leaf.pem
Error: invalid CA certificate: invalid certificate: not a CA certificate (no CA basic constraint)
```

### The installed name is derived from the filename

You don't pass a name to `install` — Koi derives one from the PEM file's stem,
sanitized and prefixed with `koi-`:

| PEM file | Installed name |
| -------- | -------------- |
| `step-ca-root.pem` | `koi-step-ca-root` |
| `rootCA.pem` | `koi-rootCA` |
| `koi-root.pem` | `koi-koi-root` |

That derived name is what you pass to `koi trust remove`, and what `koi trust list`
shows. (The `koi-root.pem` → `koi-koi-root` case is not a typo: the `koi-` prefix is
always added, even when the file already starts with `koi`.)

Re-installing the same filename updates the tracked entry in place rather than
duplicating it.

---

## List what Koi installed

```sh
koi trust list
```

```console
NAME                          INSTALLED             FINGERPRINT (sha256)
koi-step-ca-root              2026-06-15T09:12:04Z  9f86d081884c7d65...
koi-koi-root                  2026-06-15T09:30:18Z  e3b0c44298fc1c14...
```

This lists **only the roots Koi installed** — tracked in `state/trust.json` inside
the [data directory](../reference/security-model.md). It is deliberately *not* a
dump of your whole OS trust store; Koi never enumerates the roots it didn't put
there. Add `--json` for machine-readable output:

```sh
koi trust list --json
```

---

## Remove a Koi-installed root

Pass the name shown by `koi trust list`:

```sh
sudo koi trust remove koi-step-ca-root
```

```console
Removed CA "koi-step-ca-root" from the OS trust store.
```

`remove` only acts on roots tracked in `state/trust.json`. Ask it to remove a name
it doesn't know and it refuses rather than guessing:

```console
$ koi trust remove some-other-root
Error: no Koi-installed CA root named "some-other-root" (run `koi trust list` to see them)
```

Roots Koi did not install are never enumerated or modified.

---

## Real use cases

### Trust step-ca / mkcert / Caddy internal roots

`koi trust install` works with any CA root. It makes the whole
machine trust certs the tool issues — no per-app `--cacert`:

- **step-ca** — `step ca root root.pem` writes the root; then `sudo koi trust install
  root.pem`. Anything step-ca issues is now trusted system-wide.
- **mkcert** — `mkcert -install` already trusts its root on the local machine. To push
  that same root to *other* machines, copy `$(mkcert -CAROOT)/rootCA.pem` over and run
  `sudo koi trust install rootCA.pem` there.
- **Caddy** — Caddy's automatic-HTTPS internal issuer writes a root at
  `$XDG_DATA_HOME/caddy/pki/authorities/local/root.crt`. Install it with `sudo koi
  trust install root.crt` to trust Caddy-issued local certs.

---

## Per-platform behavior

`install`, `list`, and `remove` use each OS's native trust mechanism. The PEM and
derived name are identical across platforms; only the underlying store differs.

| Platform | Install | Remove | List source |
| -------- | ------- | ------ | ----------- |
| **Linux** | Writes `/usr/local/share/ca-certificates/<name>.crt`, then runs `update-ca-certificates` | Deletes that file, then `update-ca-certificates --fresh` | `state/trust.json` |
| **Windows** | `certutil -addstore Root` into the machine Root store | `certutil -delstore Root <name>` | `state/trust.json` |
| **macOS** | `security add-trusted-cert` with `trustRoot` into the System keychain | `security delete-certificate -c <name>` from the System keychain | `state/trust.json` |

On all platforms, `koi trust list`/`remove` work off Koi's own `state/trust.json`
record — they never scrape the OS store. The OS store is the source of truth for
*trust*; `state/trust.json` is the source of truth for *what Koi added*.

> **macOS caveat.** macOS `remove` matches by certificate **common name** via
> `security delete-certificate -c <name>`. The name Koi tracks is the
> filename-derived name, not necessarily the certificate's CN, so removal on macOS
> can fail to find the cert if the two differ. If `koi trust remove` reports a
> `security` error on macOS, remove the root from **Keychain Access → System** by
> hand, then `koi trust remove` clears the stale `state/trust.json` entry.

---

## Command reference

```sh
koi trust install <pem-path>   # Install a CA root (elevation required); name derived from filename
koi trust list [--json]        # List the roots Koi installed (from state/trust.json)
koi trust remove <name>        # Remove a Koi-installed root by its derived name (elevation required)
```

There is no HTTP API for `koi trust`: these are CLI-only, local operations on the OS
trust store. They are not part of `/openapi.json`.

---

## Troubleshooting

### `not a CA certificate`

The PEM you passed is a server/leaf certificate, not a CA root. `koi trust install`
only installs roots (certs with the CA basic constraint). Find the actual root —
e.g. `step ca root` or `$(mkcert -CAROOT)/rootCA.pem` — and install that instead.

### Permission denied / `certutil`/`update-ca-certificates` exit code

Installing or removing a trusted root mutates the system store, which needs
elevation. Re-run with `sudo` (Linux/macOS) or from an **Administrator** shell
(Windows).

### `no Koi-installed CA root named "…"`

`koi trust remove` only manages roots tracked in `state/trust.json`. Run `koi trust
list` to see the exact derived names. (Remember the `koi-` prefix and the
filename-stem derivation — `koi-root.pem` lists as `koi-koi-root`.)

## See also

- [integrations guide](./integrations.md) — Prometheus and Traefik/Caddy label
  interop (the `koi trust` material now lives here, in `trust.md`).
- [security model](../reference/security-model.md) — the daemon access token, bind
  addresses, and the data directory where `state/trust.json` lives.
