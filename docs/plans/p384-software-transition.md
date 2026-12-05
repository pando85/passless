# P-384 software transition (experimental integration)

Tracks PL-03 in [the migration roadmap](https://github.com/pando85/passless/pull/657). This draft pins the unreleased soft-fido2 #194 revision solely for integration testing. Before merging, replace all four git dependencies with the released version, regenerate and commit Cargo.lock, and rerun CI.

New registration can opt in via `[security] enable_p384 = true` or `--enable-p384`. Existing human ES256 and agent ES256/Ed25519 behavior stays the default. RP order remains authoritative. P-384 is not PQ protection. TPM remains limited to its existing algorithms. Disabling registration does not disable authentication with previously created P-384 credentials.

Software format v2 preserves its provider and version in both serialization paths; legacy v1 remains byte-compatible. Backup format and encryption remain unchanged, but algorithm/version validation now accepts valid P-384 scalars. Do not mix builds that lack P-384 support with a shared store containing new credentials: old binaries may discard software format versions. Establish recovery and update all clients before opt-in. No production deployment until independent verification, full human/agent ceremonies and storage/backup migration tests pass.
