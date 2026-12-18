# koi-crypto

Cryptographic building blocks for Koi: files and folders only Koi's account may read (with sealing on Windows and Linux), owner-only secret-file writes, HMAC-SHA256 for webhook signatures, and certificate fingerprints.

Certmesh policy belongs to `koi-certmesh`. Cryptographic helpers do not establish an independent identity or permission policy. The crate has no optional features.

## Development

Read [architecture](../../docs/reference/architecture.md) for ownership boundaries and [launch readiness](../../docs/launch/README.md) for the supported-versus-tested journey matrix. This README describes repository source; it does not assert package publication or physical acceptance.

```sh
cargo test -p koi-crypto --locked
```

Platform-dependent tests can require explicit facilities or remain ignored in ordinary runs. See [validation](../../docs/qa/validation-suite.md) before interpreting a green result.

Licensed under Apache-2.0 OR MIT; see the workspace license files.
