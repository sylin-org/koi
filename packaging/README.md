# Preparing Koi packages

Koi runs without these build tools, hosted jobs or signing accounts. Use a local source build or the native archives on an isolated network. The tag workflow only uploads build artifacts for review. It cannot create a public release, install a service or change OS trust.

## Unsigned rehearsal on dev

Use **Actions → Release packages → Run workflow** on `dev` with `dry_run` checked. The [manual dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onworkflow_dispatchinputs) runs the same checks and seven builds. Other branches and unchecked dispatches skip verification and all dependent jobs. No signing step runs on dispatch. Review `koi-v0.0.0-dryrun` only as a test artifact. The generated download URLs use `example.invalid`. Native payloads keep the source revision. RPM and Debian metadata use the workspace version with a `~dryrun` suffix, for example `2.0.0~rc.1~dryrun`, to avoid a hyphen in the version field. No tag, release or package submission is created.

Locally run `python3 -B packaging/release.py check v0.0.0-dryrun --dry-run`. Use the same synthetic tag and final flag for `bundle` and `assemble`. Tag pushes always check the workspace release or release candidate version and main ancestry.

## Release procedure

1. Integrate all changes through `dev`. Set a workspace release or release candidate version, regenerate the lockfile and complete the [release acceptance checks](../docs/analysis/release-acceptance.md), including the disconnected drill. Review the release into `main` before tagging. Development versions are refused.
2. A pushed `vX.Y.Z` or `vX.Y.Z-rc.N` tag (positive N) must match the version and be reachable from the main branch. The [workflow](../.github/workflows/release.yml) runs the gate and uses [native hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) for Linux x64 and arm64, Windows x64 and both Mac architectures. The musl builds must pass a static executable check. Each archive contains `koi`, `koi-k8s`, licenses and the README.
3. Review the `koi-vX.Y.Z` artifact. Complete [native RPM signing](#native-rpm-signing-before-assembly) before the final offline checksum signature. Verify `sha256sum -c CHECKSUMS.txt` from its root and inspect each `*.cdx.json`. CycloneDX 1.5 inventories the target-filtered Cargo graph for both programs including build dependencies, excluding dev-only edges. Hashes identify the actual programs and locked registry archives. This scope excludes system libraries, OS tools and individual files inside bundled native sources. A checksum alone does not authenticate the publisher.
4. Install and remove test packages in disposable environments. Confirm the Windows programs and both macOS architectures meet your signing requirements. Check the generated `koi.rb` (Homebrew), `koi.json` (Scoop) and `Sylin.Koi.yaml` (WinGet singleton) against the exact archive names and URLs before separate publication. `winget validate --manifest Sylin.Koi.yaml` checks the manifest. These templates assume the published files keep their artifact names at the matching GitHub release. No package catalog submission is automatic.

For a local rehearsal run `python3 -B packaging/test_release.py` (Python 3.11+) and `cargo test --locked -p koi-daemon --test release`. The former creates disposable sample payloads for all seven targets and verifies the manifest digests. The latter parses the workflow, release matrix, macOS CI and WinGet template. For real archives follow the build job with a matching workspace release or release candidate version. The Python script uses only the standard library.

Linux GNU builds use the `package.metadata.deb` and `package.metadata.generate-rpm` tables in each binary crate. [cargo-deb](https://github.com/kornelski/cargo-deb) takes a package name. [cargo-generate-rpm](https://github.com/cat-in-136/cargo-generate-rpm) takes the workspace member directory. Packages place each executable in `/usr/bin` with its licenses. Service enrollment remains an explicit step. NixOS users can run `nix build .#koi .#koi-k8s` from the source flake or override its nixpkgs input with a trusted local checkout. The flake is a source build template. Pin nixpkgs in the consuming system's lockfile before relying on it for repeatable releases.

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

- For [Windows Authenticode](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature) configure secrets `KOI_WINDOWS_PFX_BASE64` and `KOI_WINDOWS_PFX_PASSWORD` plus variable `KOI_WINDOWS_TIMESTAMP_URL`. Both executables must have a valid signature and a timestamp before packaging.
- For [Apple notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) configure secrets `KOI_MAC_P12_BASE64`, `KOI_MAC_P12_PASSWORD`, `KOI_MAC_DEVELOPER_ID`, `KOI_MAC_API_KEY_BASE64` (App Store Connect private key), `KOI_MAC_API_ISSUER` and `KOI_MAC_API_KEY_ID`. The hook imports into a temporary keychain, signs and verifies both tools, submits a ZIP of the same binaries and requires an Accepted result. The distributed CLI tarballs have no stapled ticket. Test offline Gatekeeper behavior on the target OS separately.
