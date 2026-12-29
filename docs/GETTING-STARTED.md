# First five minutes with Koi

For a release candidate, use a spare machine. Review **SECURITY.md** and **MIGRATION.md** before granting administrative privileges. An archive contains these guides beside the programs. In a checkout, the operator guides live in `docs/`. Rehearsal artifacts are for testing only.

## 1. Check the download

Choose your operating system and CPU. Use the static musl archive for your Linux CPU on every distribution. FreeBSD 15 amd64 uses the x86_64-unknown-freebsd archive. Unpack into a new directory after checking authenticity. For a signed release use the trusted OpenSSH signers file and verification procedure in **OPERATIONS.md**. A checksum obtained beside an unsigned download establishes integrity only.

Run `./koi --version` on Unix or `.\koi.exe --version` in PowerShell. Check the version, commit and target. For the optional Kubernetes bridge, compare `koi-k8s --version` with the same release. Keep the previous verified archive.

## 2. Try discovery without changing the machine

Run `./koi serve` as an ordinary user. Visit `http://127.0.0.1:5641/ui` on that machine. Use `./koi ask services` in another terminal. The discovery list may be empty on an isolated network. Stop the foreground process with Ctrl+C. If Koi already runs here, check `koi status` and use the existing instance.

## 3. Enable trusted names

Use a dedicated machine whose local programs you trust. The standard installation gives local callers administrative API access. For an untrusted local environment, review the hardened profile first. Make sure ports 443, 5642 and loopback 53 are available for the full experience.

On conventional systemd Linux, from the archive directory:

```sh
./koi install --machine
sudo ./koi install --machine --apply
koi status
```

For a Debian or RPM install run `/usr/bin/koi` instead of `./koi`. On Windows, use an elevated PowerShell window:

```powershell
.\koi.exe install --machine
.\koi.exe install --machine --apply
& "$env:ProgramFiles\Koi\koi.exe" status
```

Check the proposed executable, data directory, service and firewall settings before applying. Reopen the terminal to pick up PATH changes. On the first machine, run `koi launch` and choose Create space. Save the 24 words offline and complete the spot check. If a space already exists, use its invitation flow and verify the requesting machine before admission. Never create a second space to repair a failed join.

## 4. Map a harmless test page

On a test machine with Python, create an empty directory containing only a sample `index.html`. Open a terminal in it and run `python3 -m http.server 18080 --bind 127.0.0.1` (Windows can use `py -m http.server` with the same arguments). In a second terminal:

```sh
koi map demo 18080
koi routes
```

Open the exact URL from the route list. For a machine called `worker` with the default suffix, try `https://demo.worker.internal/` on an enrolled peer, then `koi explain --check demo.worker.internal` there. Check DNS, TCP, TLS (including the negotiated post-quantum key-exchange group) and HTTP individually. Wait at least ten seconds between active diagnostics on one daemon. If TLS fails, fix trust before proceeding. A mapped service is exposed to the LAN unless you specify `--loopback-only`. Never map credentials, home directories or an unauthenticated administration service. For a full overview of Koi's post-quantum transport, live CycloneDX 1.6 CBOM, local ACME v2/ARI, OpenSSH CA, and DoH capabilities, see [docs/SECURITY-FEATURES.md](SECURITY-FEATURES.md).

## 5. Clean up

Run `koi unmap demo` and stop the sample server. Follow **OPERATIONS.md** for complete service removal, including the trust and DNS checks. Keep the recovery sheet private.
