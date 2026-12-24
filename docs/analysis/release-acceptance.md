# Koi 2.0 release acceptance

Keep a separate record for each candidate. Identify the exact commit and binary digests, operating systems, identity and trust model, dates, reviewers, exceptions and unresolved failures. Use synthetic names and publish only aggregate results. Never copy operator credentials, recovery material, private logs or a lab inventory into a report.

## What qualifies a build

- CI must pass on the candidate. Follow the [packaging procedure](../../packaging/README.md). Match both programs to the workspace version, each SBOM to its binaries and the final manifest to the delivered files. Validate the WinGet template. Test native package ownership, previous-version upgrade, rollback and removal. Record which installers were exercised on which OS.
- Follow the [disconnected drill](disconnected-release-drill.md) and record differences in topology or interaction. Require a full real-time renewal window and both pre- and post-recovery observations. Preserve separate evidence for the deterministic timestamp tests.
- Run a rolling upgrade with membership changes frozen. Check every daemon revision and compare membership, duties, selected routes and attention with the baseline. Verify native DNS and TLS across machines, and application access using local, ordinary LAN and authenticated member paths. Record convergence delays and lost offers.
- Test standard and hardened installs on disposable hosts. Verify unauthenticated rejection, authorized CLI access, rotating credentials, restart, protected state permissions and reinstall. Confirm integrations have a supported token path before switching production profiles.
- For a platform recommended to end users, test a fresh installation and removal on the target OS. Record signature, trust and offline launch behavior. Clearly identify preview-only targets.

## Independent review before a broad recommendation

Have a reviewer independent of implementation inspect [the security policy](../../SECURITY.md), [the protocol](../spec/certmesh-security.md), code and regression evidence together. Use disposable identities only. Record the reviewed commit, scope, disposition of each finding, retest commit and the reviewer's decision.

| Review area | Evidence to require |
| --- | --- |
| Authority | Admission binds the intended peer. Renewal, revocation, recovery epoch and rollback behavior agree with the signed roster. |
| Local control | Standard listener reachability is explicit. Protected mode rejects missing or stale credentials, retains its settings and handles unavailable sealing keys safely. Authenticator approval covers the documented operations. |
| Application boundary | Ordinary HTTPS cannot supply a verified identity. The member transport authenticates each peer and respects withdrawal. Applications retain access policy. |
| Machine changes | Only intended service files, firewall entries, trust anchors and resolver records change. Removal preserves unrelated state. Private backups and credentials stay restricted. |
| Distribution | The independent trust anchor, native signatures, artifact hashes, build provenance and rollback documentation agree. Publisher credentials stay outside rehearsal jobs. |

An unsigned rehearsal demonstrates build and installation behavior. Record real publisher signing, platform acceptance and independent review separately. Resolve unexpected failures before tagging. Publishing requires a separate decision.
