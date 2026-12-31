# Preparing Koi packages

Koi runs without these build tools, hosted jobs or signing accounts. Use a local source build or the native archives on an isolated network. The [release workflow](../.github/workflows/release.yml) publishes on reviewed merges to `main`. Service enrollment and OS trust changes remain separate operator actions.

## Unsigned rehearsal on dev

Use **Actions → Release packages → Run workflow** on `dev` with `dry_run` checked. The [manual dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onworkflow_dispatchinputs) runs the same checks and seven builds. Other branches and unchecked dispatches skip verification and all dependent jobs. No signing step runs on dispatch. Review `koi-v0.0.0-dryrun` only as a test artifact. The generated download URLs use `example.invalid`. Native payloads keep the source revision. RPM and Debian metadata use the workspace version with a `~dryrun` suffix, for example `2.0.0~rc.1~dryrun`, to avoid a hyphen in the version field. No tag, release or package submission is created.

Locally run `python3 -B packaging/release.py check v0.0.0-dryrun --dry-run`. Use the same synthetic tag and final flag for `bundle` and `assemble`. Production runs verify the commit on `main` and the workspace release or release candidate version.

## Release procedure

Integrate changes through `dev` and update the pinned internal crates with the workspace version. Complete the [release acceptance checks](../docs/analysis/release-acceptance.md), including the disconnected drill, before merging into `main`. Do not create a tag manually. New releases run the seven-target build and static musl checks, attest the assembly and publish its contents to GitHub, then publish to crates.io and npm.

### Registry setup

Before the first merge, create a GitHub Actions environment named `release` restricted to
the `main` branch. Protect `main` and release tags. Permit the release job to create
tags and GitHub Releases with its job-scoped `contents: write` grant. Only registry
jobs use the `release` environment. Pull requests never publish.

1. The [npm trusted publisher](https://docs.npmjs.com/trusted-publishers/) for
   `@sylin-org/koi` must allow publishing from `sylin-org/koi`, workflow
   `release.yml`, environment `release`. The job uses GitHub OIDC exclusively.
2. Grant the repository access to the organization's `CARGO_REGISTRY_TOKEN`
   with rights to publish the crates in [publish.py](publish.py), including
   new crate creation for the first release. To migrate to
   [crates.io trusted publishing](https://crates.io/docs/trusted-publishing),
   enroll each crate for the same repository, workflow and environment before
   removing this repository's access to the shared token.
3. Check the release summary and run a fresh installation after publication.
   If a registry job fails, rerun the failed job at the original commit. The
   workflow checks exact versions, skips existing packages and rejects a mismatched
   repository or a yanked crate. For a failure after GitHub created a release,
   rerun all jobs at the same current main commit to rediscover it. Investigate any
   inconsistent tag or incomplete draft before retrying. Never move a published tag.

### How versions work

Set `workspace.package.version` in `Cargo.toml` and refresh `Cargo.lock` before
merging. The release workflow accepts `X.Y.Z` and `X.Y.Z-rc.N`. A new version
creates a matching `v` tag and native GitHub Release at the checked commit.
Release candidates use a GitHub prerelease and npm's `next` channel. Stable
releases use `latest`. Unchanged versions on subsequent commits skip publication.

In the runner checkout, the npm job generates the package version and SHA-256
pins from the workspace version and published assets. It verifies each pin against
the release checksum file and GitHub's asset digests. The checked-in npm files are
a known-good standalone example. No per-release checksum commit is required.
The workflow installs and tests the same tarball it publishes with public access.
The independent Cargo job verifies all pending packages with a locked dry run,
publishes in dependency order and checks the registry again.

### Distribution checks

Verify `sha256sum -c CHECKSUMS.txt` from the downloaded release directory and inspect the CycloneDX SBOMs. Exercise package installation and removal in disposable environments. Test the two npm commands with `koi --version` and `koi-k8s --version`. Use `cargo install --locked koi-daemon` and `cargo install --locked koi-k8s` to test crates.io.

Homebrew, Scoop and WinGet catalog submissions remain manual. Native RPM signing and offline publisher signatures below are separate distribution operations. Keep separately signed RPMs and their regenerated checksum list outside the immutable GitHub release.

For a local rehearsal run `python3 -B packaging/test_release.py` (Python 3.11+) and `cargo test --locked -p koi-daemon --test release`. The former creates disposable sample payloads for all seven targets and verifies the manifest digests. The latter parses the workflow, release matrix, macOS CI and WinGet template. For real archives follow the build job with a matching workspace release or release candidate version. The Python script uses only the standard library.

Linux has one static musl build per CPU (i686, x86_64 and aarch64). The npm launcher, GitHub archives and Sylin repositories use those same binaries. The standalone x86_64 and aarch64 DEBs and RPMs wrap the archive payloads and CI compares them byte for byte. The signed Sylin repository also packages i686.

For FreeBSD 15 amd64, install clang, lld and CMake on Linux and add the x86_64-unknown-freebsd Rust target. Source packaging/freebsd.sh before building both programs with Cargo for that target. The helper verifies the pinned 15.1 base archive before unpacking the sysroot. Set FREEBSD_BASE to reuse a local base.txz. CI inspects both ELF headers and loaders. Run both programs on FreeBSD for native acceptance.

The Linux packages use the `package.metadata.deb` and `package.metadata.generate-rpm` tables in each binary crate. [cargo-deb](https://github.com/kornelski/cargo-deb) takes a package name. [cargo-generate-rpm](https://github.com/cat-in-136/cargo-generate-rpm) takes the workspace member directory. Packages place each executable in `/usr/bin` with its licenses. Service enrollment remains an explicit step. NixOS users can run `nix build .#koi .#koi-k8s` from the source flake or override its nixpkgs input with a trusted local checkout. The flake is a source build template. Pin nixpkgs in the consuming system's lockfile before relying on it for repeatable releases.

## Native package inputs

Run `cargo generate-rpm -p "crates/$name" --target "$TARGET" --output "$base.rpm"` at the workspace root. In [cargo-generate-rpm 0.21.1](https://docs.rs/crate/cargo-generate-rpm/0.21.1/source/src/config/asset_info.rs), `get_asset_rel_path` rewrites `target/release/<binary>` to `target/<triple>/release/<binary>` under the selected target directory. The source lookup tries the working directory first, then the manifest directory. RPM licenses therefore use `LICENSE-MIT` and `LICENSE-APACHE`. The Debian table uses paths relative to the member manifest. The workflow extracts both packages and compares installed programs and licenses byte for byte.

The native musl jobs set the C compiler and Rust linker to `musl-gcc`. Only the Linux UAPI headers are linked when missing. The build checks kernel header visibility and static linking. The flake supplies CMake, Perl and pkg-config on both architectures and NASM on x86_64. The Windows prebuilt assembler feature supplies no Linux tools. On each native Nix host run `nix build --no-write-lock-file .#koi .#koi-k8s` with the intended nixpkgs input.

## Native RPM signing before assembly

Some target systems require an embedded RPM signature. Fedora 45 refused the unsigned rehearsal packages in our test. A detached signature on the checksum list alone does not satisfy that policy. Use a dedicated RPM signing key and distribute its authenticated public key separately. Never disable package verification to install Koi.

1. On an offline signing host, verify the original job manifest and inspect the payloads. Start an empty staging directory with only the seven archives, seven SBOMs, four DEBs and four RPMs. Keep the original signed-off inputs immutable. Work on copies.
2. With the approved key selected, use `rpmsign --addsign` on each staged RPM. Verify with `rpmkeys --checksig` and the trusted keyring. Require the expected signer and a valid signature on each. Compare both extracted executables and licenses with the verified originals again.
3. From the matching verified source checkout run `python3 -B packaging/release.py assemble "$TAG" stage`, using the actual tag. For a test with a **disposable** key only, use `v0.0.0-dryrun` and append `--dry-run`. Confirm the only changed asset hashes are the four RPMs. Sign the **new** checksum list only after that comparison and the install tests pass.
4. In a disposable destination with the signing public key trusted, test installation, upgrade, rollback and removal with native verification enabled. On a system that requires signatures, hold the RPMs until these checks pass.

## Offline publisher signature

Keep the signing private key offline under the release operator's control. Do not use host, mesh or personal login keys. Distribute the public fingerprint and a trusted allowed-signers file independently in advance. The signers file has one line of the form `koi-release namespaces="koi-release-v1" ssh-ed25519 PUBLIC_KEY_BASE64`. The review job has no signing key for this operation.

After verifying all assembled files on a trusted workstation, sign the exact checksum bytes using a dedicated approved OpenSSH signing key. Do not edit line endings or regenerate the list after signing. Keep the signature beside the manifest. Rehearsals must never receive the production signature.

```sh
ssh-keygen -Y sign -f /offline/koi-release-key -n koi-release-v1 dist/CHECKSUMS.txt
python3 -B packaging/verify.py dist /trusted/koi-allowed-signers
```

Use an independently trusted verifier. Check all assets on the signing machine. Consumers may verify only the selected downloads with the same signed list. If a key is lost or replaced, stop releases until operators have authenticated the replacement fingerprint. Do not use the project key to authenticate its own replacement after compromise.

Native packages install the program only. Follow [migration and ownership](../docs/MIGRATION.md) for service setup. RC metadata uses `2.0.0~rc.N` to order upgrades before `2.0.0`. Catalog templates in candidate builds are for validation only.

## Signing hooks

Restrict release tag creation and secrets to trusted release operators. Leave all signing inputs absent for unsigned test builds. Partial signing configuration fails the affected job. Never include signing material in the repo or release artifact.

- Windows builds pass only `koi.exe` and `koi-k8s.exe` to the pinned
  [Sylin signing workflow](https://github.com/sylin-org/.github/tree/main/signing).
  The old PFX secrets are unused. The dev rehearsal remains unsigned. Until the
  Public Trust proof passes, production uses `enforce: false`. On main, the
  `signing_proof` dispatch uses a preauthorized SHA and cannot publish. After
  the proof require signing on pushes to main. Package and hash both returned
  files before generating the SBOM, manifests, checksums and attestations.
- For [Apple notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) configure secrets `KOI_MAC_P12_BASE64`, `KOI_MAC_P12_PASSWORD`, `KOI_MAC_DEVELOPER_ID`, `KOI_MAC_API_KEY_BASE64` (App Store Connect private key), `KOI_MAC_API_ISSUER` and `KOI_MAC_API_KEY_ID`. The hook imports into a temporary keychain, signs and verifies both tools, submits a ZIP of the same binaries and requires an Accepted result. The distributed CLI tarballs have no stapled ticket. Test offline Gatekeeper behavior on the target OS separately.
