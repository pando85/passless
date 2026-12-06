# Post-quantum migration: Passless and soft-fido2

Status: proposed | Scope: software FIDO2 authenticator with the `pass` backend | Updated 2026-12-06

This document is the coordination point for the migration across [Passless](https://github.com/pando85/passless) and [soft-fido2](https://github.com/pando85/soft-fido2). Each implementation PR should reference its work package below, publish its validation evidence, and update this plan when assumptions or dependencies change.

## 1. Goals and boundaries

- Preserve existing users, credential IDs, authentication behavior, pass-compatible OpenPGP files, hierarchical recipient policies and Git synchronization.
- Support standards-based post-quantum WebAuthn credential signatures and independently protect stored private keys with hybrid OpenPGP encryption.
- Make algorithms and key formats replaceable without duplicating protocol logic or implementing cryptographic primitives ourselves.
- Preserve CTAP/WebAuthn semantics, security checks, and existing advertised capabilities. Distinguish protocol interoperability, version conformance, and official FIDO certification.
- Default to compatibility until interoperability is demonstrated; provide explicit opt-in and fail-closed policy controls.
- Preserve all human and agent authorization, UP/UV, credProtect, counter, backup-state, RP binding, cancellation and revocation invariants.

Out of scope for this migration: TPM key generation, portable parent migration, TPM sealing changes, custom hybrid WebAuthn signatures, new PIN/UV wire protocols, changes to the general password store outside the Passless namespace, automatic server-side passkey rotation, and new certification claims. Existing TPM behavior must remain unchanged, including no silent software fallback. The local backend may receive shared serialization compatibility fixes but is not the security target.

## 2. Standards baseline and threat model

| Reference | Role | Status |
| --- | --- | --- |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA signatures | Standard |
| [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) | ML-DSA COSE identifiers, AKP encoding and seed representation | Standard |
| [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) | OpenPGP composite ML-KEM encryption | Standard |
| [CTAP 2.3](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html) | Authenticator semantics and transport limits | Proposed Standard; retain actual supported version claims |
| [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) | RP and browser interface | W3C Recommendation, 2026-08-25 |
| [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) | Fully specified COSE algorithms | Standard |
| [SEC 1 v2.0, section 4.1.6](https://www.secg.org/sec1-v2.pdf) | ECDSA public-key recovery | Technical reference |
| [FIDO server 2.3 requirements](https://fidoalliance.org/specs/fidoserver/fido-server-v2.3-rd-20260226.html) | Ecosystem algorithm requirements | Review draft |
| [ML-DSA for Web Authentication](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/) | Integration and transport considerations | Internet-Draft, non-normative for existing conformance |
| [WebAuthn algorithm policy explainer](https://github.com/w3c/webauthn/blob/main/explainers/alg-policy.md) | Future credential upgrade mechanism | Proposal only |
| [GnuPG 2.5.24 announcement](https://lists.gnupg.org/pipermail/gnupg-announce/2026q3/000516.html) | RFC 9980 processing option | Capability lead, not interoperability proof |

Treat a future classical or quantum break of asymmetric primitives as a threat model, not an assertion that existing algorithms are practically broken. There are independent security boundaries:

1. Credential signatures: an attacker with the RP's public key could potentially forge assertions if that signature algorithm is broken. Local PIN, consent, encrypted storage and TPM do not prevent off-device forgery.
2. Stored credential confidentiality: historical Git objects and backups may be harvested now and decrypted later if their OpenPGP key encapsulation is broken. One classical-only recipient of a multi-recipient file is sufficient to undermine the intended PQ protection.
3. PIN/UV channel: existing CTAP protocols use P-256 ECDH. Keep the specified wire protocol; do not describe the resulting authenticator as end-to-end post-quantum.
4. Local compromise: software keys remain accessible during authorized signing/decryption. PQ algorithms do not protect against host compromise. The unencrypted local storage backend is not equivalent to the pass backend.

The initial goal is stronger classical signatures as an interim mitigation, PQ signatures, and PQ-protected current storage, with explicit disclosure of remaining risks. ML-KEM is for key establishment, not WebAuthn signatures.

### 2026-12-05 threat-model refinement: credential public-key exposure

The indexed summary of [Webauthn and ECDSA P-256](https://fy.blackhats.net.au/blog/2026-12-05-webauthn-p256/) ([accessible indexed summary](https://devblogs.sh/posts/webauthn-and-ecdsa-p-256)) recommends limiting exposure of registered public keys, stronger classical algorithms such as ES384/RS256, and incident-triggered re-enrollment. The original article was not retrievable when this update was prepared; this plan uses the indexed summary and independently checked standards, not an asserted full-text review.

- Per-RP credential public keys are ordinarily distributed less widely than WebPKI keys. This reduces routine exposure and limits the scope of a single compromised credential, but does not confer cryptographic secrecy. An RP breach, backups, logs, registration transcripts, exported public keys and other copies can disclose them. ECDSA public-key recovery from a known signed message and signature (SEC 1 v2.0 §4.1.6) also means assertion transcripts can expose candidate public keys. Treat full transcripts as security-sensitive and minimize collection and retention.
- Restrict access to RP credential databases, backups and exports; encrypt at rest with separately managed keys where appropriate. These are defense-in-depth measures, not a change to WebAuthn or a claim that public keys are secrets equivalent to passwords. The RP must still be able to verify assertions. A one-way hash of a public key is not a drop-in replacement for the verification key.
- Distinguish exposure of RP-side public keys/transcripts from disclosure of Passless encrypted private material and compromise of a live authenticator. Each incident has a different scope, but a credible signature break can require revocation and replacement even when private storage remains encrypted.
- No published evidence here establishes a practical break of P-256. Do not equate P-384 or RSA with quantum resistance, and do not assume Ed25519 is a safe hedge against a general elliptic-curve attack.
- Passless can minimize its own exposure and help users rotate credentials, but cannot secure arbitrary RP databases, infer a breach automatically, or revoke credentials at third-party services. Treat server-side recommendations as deployment guidance, not required work in these two repositories.

## 3. Architecture and ownership

```mermaid
flowchart TD
    RP[RP / browser / platform] --> CTAP[soft-fido2 CTAP / UHID]
    CTAP --> ALG[Shared COSE registry and key codec]
    AG[Passless agent registration / signing] --> ALG
    ALG --> SW[SoftwareCredentialKeyProvider]
    SW --> CR[soft-fido2-crypto classical and ML-DSA]
    CTAP --> ST[Passless credential storage]
    AG --> ST
    ST --> GPG[pass / OpenPGP encryption policy]
    GPG --> GIT[Existing .gpg files and Git sync]
```

**soft-fido2 owns** cryptographic implementations via vetted dependencies, COSE encoding, key material validation and versioning, provider capabilities, CTAP negotiation, attestation/assertion construction, and transport tests.

**Passless owns** product policy, storage compatibility, OpenPGP recipient enforcement, migration tooling, human/agent integration, inventory and release coordination. No duplicate algorithm-specific COSE encoder in the agent path.

Current implementation anchors (reviewed against Passless 0.27.4 and soft-fido2 0.19.0; revalidate before implementation):

- Passless: `cmd/passless/src/authenticator.rs` advertises ES256; `agent/register.rs` selects supported provider algorithms and encodes COSE independently; `agent/sign.rs` uses the stored algorithm.
- Passless: `storage/credential.rs` stores the algorithm and provider key material but omits software version metadata in legacy serialization; `credential_backup.rs` assumes software format v1 and 32-byte private material.
- Passless: `storage/pass/mod.rs` provides GnuPG encryption, multiple decryption backends, atomic file writes and re-encryption; `storage/pass/gpg_id.rs` resolves effective recipient selectors.
- soft-fido2: `soft-fido2-ctap/src/key_provider.rs`, `commands/make_credential.rs`, `commands/get_info.rs`, `commands/get_assertion.rs`, `authenticator.rs`, `commands/client_pin.rs`, and `soft-fido2-transport`.

## 4. Work packages and sequencing

| ID | Owner | Deliverable | Depends on | Status |
| --- | --- | --- | --- | --- |
| SF-01 | soft-fido2 | Crypto-agility and shared codecs | — | In progress: [soft-fido2#192](https://github.com/pando85/soft-fido2/pull/192) |
| PL-01 | Passless | OpenPGP capability and interoperability spike | — | In progress: [Passless#658](https://github.com/pando85/passless/pull/658) |
| SF-02 | soft-fido2 | ML-DSA software provider and CTAP integration | SF-01 | In progress: [soft-fido2#193](https://github.com/pando85/soft-fido2/pull/193), [#195](https://github.com/pando85/soft-fido2/pull/195) |
| SF-03 | soft-fido2 | P-384 classical transition; evaluate RSA | SF-01 | In progress: [soft-fido2#194](https://github.com/pando85/soft-fido2/pull/194) |
| PL-02 | Passless | Pass backend PQ policy and safe re-encryption | PL-01 | Planned |
| PL-03 | Passless | Integrate released soft-fido2; human/agent and storage | SF-03 for classical milestone; SF-02 for PQ milestone | In progress: [Passless#661](https://github.com/pando85/passless/pull/661), [#662](https://github.com/pando85/passless/pull/662) |
| PL-04 | Passless | Exposure-aware inventory, diagnostic redaction and incident rotation guidance | Independent for audit; PL-03 for new algorithms | In progress: [Passless#660](https://github.com/pando85/passless/pull/660) |
| VAL-01 | Both | Cross-stack validation and migration rehearsal | PL-02, PL-03, PL-04 | Planned |
| REL-01 | Passless | Opt-in rollout and documentation | VAL-01 | Planned |
| FUT-01 | Both | Track standards for PIN/UV and credential upgrades | Independent | Deferred |

SF-01 and PL-01 can run in parallel. SF-03 and SF-02 can proceed independently after SF-01; prioritize a small P-384 implementation and its Passless integration rather than waiting for full PQ ecosystem support. PL-04 audit and redaction can start immediately. PL-02 may ship independently of ML-DSA if its own acceptance tests pass. Do not couple the release of storage protection or classical mitigation to RP adoption of PQ signatures. The tracker lives here; link actual issues, implementation PRs, release tags and evidence as work proceeds.

### SF-01 — Crypto-agility without behavioral changes

- Centralize algorithm descriptors, COSE public-key encoding, key material validation and provider capabilities; reuse existing interfaces rather than adding unnecessary abstraction layers.
- Separate generation policy from signing support for existing credentials. Advertise only effective supported and enabled algorithms; preserve required baseline capabilities.
- Keep existing public API compatibility where feasible; document any necessary breaking API changes. Preserve legacy ES256/EdDSA/Ed25519 behavior and aliases only where standards permit.
- Explicitly version software key material; reject unknown, partial, mismatched and malformed provider/algorithm/version combinations rather than reinterpreting them.
- No changes to the TPM provider or existing defaults.

Exit: existing tests and legacy fixtures pass; human and agent encoders can share the same implementation; unsupported combinations fail closed.

### SF-02 — Post-quantum credential signatures

Initial targets: ML-DSA-44 (-48) and ML-DSA-65 (-49); ML-DSA-87 (-50) only after transport validation. P-384 is now a high-priority parallel work package (SF-03), not a dependency that blocks PQ development.

Use a reviewed Rust ML-DSA implementation (evaluate RustCrypto ml-dsa and alternatives for maturity, maintained versions, no_std requirements, randomness, side-channel properties, licensing and zeroization). Use pure ML-DSA with the standard message and context rules, not a bespoke prehash or COSE_Sign1 wrapper for WebAuthn. RFC 9964 uses AKP public keys and 32-byte seeds for private representation; store the seed in an explicit algorithm-specific format, zeroize sensitive temporaries and never log secrets. Verify exact COSE fields, algorithm IDs and signature sizes.

Preserve RP/client preference order per the applicable CTAP rules and only choose supported allowed algorithms. Keep normal attestation behavior and required UP/UV semantics; do not invent attestation formats or omit required attestation to fit the transport.

| Algorithm | Public key bytes | Signature bytes | Sum |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1312 | 2420 | 3732 |
| ML-DSA-65 | 1952 | 3309 | 5261 |
| ML-DSA-87 | 2592 | 4627 | 7219 |

CTAPHID maximum message size is 7609 bytes; the actual response includes framing-independent CBOR, authenticator data, credential ID and extensions. Validate both requests and responses, actual platform limits, self-attestation, fragmentation, cancellation and memory bounds. Gate unsupported variants rather than silently truncating. Initially target discoverable credentials; non-discoverable wrapping must be supported or explicitly constrained in a standards-compatible way before advertising the relevant capability. Keep credential ID limits and CTAP conformance; a 32-byte seed alone does not establish that the full wrapped ID fits.

Exit: official vectors, independent signature verification, exact COSE fixtures, negative tests, CTAP ceremonies over real UHID, fuzzing and unchanged legacy behavior. Publish a soft-fido2 release before PL-03 integration.

### SF-03 — Classical transition (high priority)

Implement software ES384 (-35) and ESP384 (-51) using maintained RustCrypto P-384 primitives, SHA-384, WebAuthn DER ECDSA signatures, and uncompressed P-384 COSE EC2 public keys. Use algorithm-bound, versioned 48-byte secret scalar material and validate curve points, lengths and formats. Share the encoder, provider and policy between human and agent paths; review wrapped-credential size, credential ID constraints, backup formats and downgrade behavior. Preserve exact selected COSE identifiers and RP order; do not silently map P-256 keys to P-384.

Evaluate RS256 (-257) as a second interim option, not a prerequisite for P-384: its broad RP support can help when P-384 is not offered. RS256 denotes RSA PKCS#1 v1.5 with SHA-256, not a modulus size. Evaluate RSA-3072 with exponent 65537, actual client/RP acceptance, maintained library and signing implementation (including blinding and side-channel review), key generation latency, private serialization, resident/nonresident handling, backup/transport limits and independent verification. RSA-2048 is not the desired new-key baseline. If RSA cannot satisfy the security and portability gates, defer it and document why; do not implement RSA primitives in-house. Neither alternative is post-quantum.

Exit: independent signature verification, exact COSE fixtures, malformed/mismatched key rejection, default/legacy compatibility, resident and applicable nonresident CTAP ceremonies, agent ceremonies, pass storage and backup round trips, and browser/RP compatibility evidence. No TPM changes.

### PL-01 — OpenPGP interoperability spike

Determine actual capability, not just version strings. GnuPG 2.5.24 introduces `--allow-9980` for RFC 9980 processing; prove key creation/import, encryption and decryption of standards-compliant packets, and identify any differences from earlier experimental Kyber formats. Test supported GnuPG versions, gnupg-bin, gpgme/prs-lib, pass CLI and other supported clients sharing the store. Evaluate a v4/v6 compatible hybrid encryption subkey (ML-KEM-768 + X25519, OpenPGP algorithm 35) and AES-256 data encryption; confirm key binding, recipient selection, and key backup/restore. Do not assume the user's existing GPG identity, hardware token or clients can support it.

Exit: reproducible isolated-keyring integration tests, tested version/backend matrix, verified packets and round trips, documented minimum supported capability and upgrade procedure. If a backend cannot process PQ files, report it and require explicit compatible backend selection; do not silently downgrade.

### PL-02 — Pass backend policy and storage migration

Keep the existing pass format and directory hierarchy. Audit the effective encryption subkeys for every Passless entry, including nested .gpg-id overrides, aliases/groups, expiry and revocation. Distinguish keyring capability, intended recipient policy and actual ciphertext packet protection. Unknown or unverifiable algorithms/recipients must not be reported as protected.

In strict mode enforce that every effective recipient is an approved RFC 9980 composite encryption subkey; prevent unintended extra or classical recipient packets and verify the actual emitted ciphertext before atomic publication. Use structured GnuPG status/metadata or a reviewed packet parser rather than fragile localized output. Explicitly handle hidden recipients, ambiguous selectors and concurrent recipient/keyring changes. Do not rely on an algorithm name alone, invent cryptography or weaken trust checks.

Reuse the existing re-encryption and atomic publication logic. Review every encryption path, including PIN state and agent stores when they use pass. Inventory any remaining plaintext metadata or independent protection schemes and report them accurately.

Proposed UX (names are illustrative, reuse existing commands where sensible): read-only crypto audit/doctor; explicit dry-run and apply for re-encryption. Produce redacted per-file outcomes and aggregate status. The audit must not decrypt all secrets unnecessarily or log private material.

Migration order:
1. Inventory clients, keyrings, effective policies and historical exposure.
2. Provision/import hybrid encryption subkeys through GnuPG; backup and verify recovery in an isolated keyring; update all participating clients.
3. Freeze competing writers/sync during migration or use an equivalent verified concurrency protocol. Dry-run against the intended recipient policy.
4. Re-encrypt only Passless-owned files with validated recipients, verify decryptability and unchanged credential contents before replacement, maintain resumable progress and preserve atomic per-file writes. No plaintext temporary files, no silent fallback.
5. Verify the complete working tree and clean sync state before publishing; do not publish partial migration as complete. Provide explicit recovery if interrupted and keep old decryption keys securely until verified migration and recovery are complete.
6. Enable strict encryption policy only after the store and all required clients pass validation.

Git history: re-encryption protects new ciphertext, not copies already collected by third parties. Report historical exposure separately. A new repository or explicitly coordinated history rewrite may reduce future exposure but cannot erase remote clones, caches or backups. Never force-push, delete history, remove keys or modify unrelated pass files automatically. Credential replacement and RP revocation are the remedy for keys potentially exposed through historical copies.

Exit: mixed/nested recipients, stale/expired keys, unsupported backends, malformed ciphertext, injected classical recipient, interrupted migration, concurrent sync and rollback tests pass. No secrets in diagnostics; ordinary pass/Git interoperability preserved.

### PL-03 — Integrate post-quantum FIDO2 in Passless

- Consume the released soft-fido2 library, including the shared COSE codec, for human and agent registration/signing. Preserve current authorization and audit semantics.
- Add separate new-registration and existing-authentication algorithm policies, with legacy-compatible defaults and explicit experimental PQ opt-in. Strict policies must fail closed; label restrictive policies accurately if they cannot meet a claimed FIDO profile's requirements.
- Keep on-disk compatibility: read legacy software records, write legacy-compatible records when appropriate, preserve explicit new format versions for new algorithms. Do not silently downgrade or discard version fields. Document downgrade behavior for older clients and prevent writing newer keys into stores where unsupported clients may overwrite or corrupt them.
- Adapt backup/restore validation to the algorithm/provider/version, retain AES-256-GCM, verify exact round trips and preserve eligibility flags. No change to wrapping-key distribution in this scope.
- Inventory signature algorithm separately from current storage encryption, historical Git exposure, backup protection and PIN/UV channel. No generic "PQC secure" indicator.
- Test agent IPC/JSON/base64 and browser transport bounds (including existing 16 KiB protocol cap) using real encoded ceremonies. Do not raise limits globally without bounded validation.
- Keep TPM defaults, supported algorithms, serialization and hardware-only guarantees unchanged.

Exit: human and agent register/authenticate each released new algorithm against an independent verifier, with unchanged policy enforcement; pass store reload/sync and backup/restore work; old credentials remain usable; no TPM regressions. Ship the classical milestone independently of ML-DSA and PQ OpenPGP where tests allow.

### PL-04 — Exposure-aware inventory, policy and incident response

- Add a read-only local inventory grouped by RP and signature algorithm (ES256/ESP256, Ed25519/EdDSA, ES384/ESP384, RSA with known modulus strength, ML-DSA, unknown), separately from storage protection and historical exposure. Prefer existing metadata when available; if decryption is required for algorithm inventory, require explicit local unlock and use bounded reads, never exposing private material. No telemetry or remote RP probing by default.
- Record user-supplied incident scope locally (affected RP/account or all affected credentials) and show actionable rotation guidance, without claiming that public keys were exposed or the algorithm was broken. Keep statuses distinct: unknown, review recommended, replacement pending, replacement verified by user, RP revocation confirmed by user. Local deletion is not server revocation.
- Audit human CTAP, agent IPC/CDP, debug logs, error paths, diagnostics and CI artifacts. Do not persist complete registration/assertion transcripts, raw credential public keys, signatures paired with message hashes, private keys or sensitive account/credential identifiers by default. Allow bounded synthetic-fixture diagnostics for tests. Keep necessary audit security events and redacted algorithm IDs; do not reduce authorization visibility.
- Expose explicit registration policies: compatible (existing defaults), strengthened-classical/PQ (allow only explicitly approved stronger algorithms for new registrations), and experimental PQ-only. Names are provisional. Treat legacy authentication policy separately, preserve recovery, respect client ordering and do not claim restrictive profiles meet every mandatory FIDO capability. No fallback to a disallowed algorithm on negotiation failure.
- Publish RP-side guidance for operators (including IdPs): access control/encryption and minimized retention for credential databases, backups, exports and ceremony logs; offer stronger algorithms in RP preference order; test recovery and re-enrollment after relevant breaches; revoke affected registrations explicitly. Do not silently change other repositories or require nonstandard WebAuthn behavior.

Exit: inventory/incident workflow and policy unit tests, no-secret logging tests (including success/failure paths and agent traces), unsupported RP recovery test, and documentation that differentiates public-key exposure, encrypted private-material exposure and verified compromise. Audit/reporting may ship before new signature support.

### Evidence update (2026-12-04)

- SF-01: [soft-fido2#192](https://github.com/pando85/soft-fido2/pull/192) passed Rust, pre-commit and the repository's FIDO 2.3 batch compatibility CI. It is not merged and does not establish certification or completion of all SF-01 requirements.
- SF-02: [soft-fido2#193](https://github.com/pando85/soft-fido2/pull/193) introduces experimental, feature-gated ML-DSA primitives and RFC 9964 AKP encoding. It deliberately does not enable CTAP generation or advertisement yet. The RustCrypto dependency requires independent validation and security review.
- PL-01: [CI run 47421165634](https://github.com/pando85/passless/actions/runs/47421165634) imported the RFC 9980 v4 secret key and decrypted both published SEIPDv1/v2 vectors, but new GnuPG 2.5.24 ciphertext was reported as PKESK version 6, algorithm 0; direct GnuPG and pass decryption failed. This reproduces the problem outside Passless. The Rust test also had a validated RP ID type mismatch, corrected in the next commit. No production PQ encryption enablement until output format and decryptability are proven.

### Evidence update (2026-12-05)

- SF-02: [soft-fido2#193](https://github.com/pando85/soft-fido2/pull/193) passed Rust, pre-commit and batch compatibility workflows, including its feature-enabled std/no_std primitive checks. Provider integration and independent verification remain pending.
- SF-03: [soft-fido2#194](https://github.com/pando85/soft-fido2/pull/194) adds opt-in ES384/ESP384 software key generation, signing, COSE encoding, version-2 scalar format, selection and wrapped-ID tests. Await CI, independent verification, full ceremonies and Passless integration. No default changes. Reserve software format v2 for P-384 and use a distinct algorithm-bound format for ML-DSA.
- PL-01: [run 47440072291](https://github.com/pando85/passless/actions/runs/47440072291) passed both Passless decryption paths on published RFC 9980 vectors. New ciphertext still fails packet inspection and both readers; direct GnuPG and pass also fail. Keep the write gate closed. Ordinary Rust build/test jobs on x86_64 and aarch64 passed; formatting was corrected in the next commit; deterministic agent validation also reported a browser concurrency test failure, not yet diagnosed.

- PL-04: [Passless#660](https://github.com/pando85/passless/pull/660) removes raw credential IDs, RP identifiers and per-credential paths from routine human and pass/local storage diagnostics; retains structured audit records. Full transcript/error-path review, captured-log tests, inventory and incident workflow remain open.

- SF-03: #194 passed Rust, pre-commit and FIDO batch compatibility at revision 026bd85; scalar validation was subsequently added for safe imports. Full independent verification and complete ceremonies remain gates.
- PL-03: [Passless#661](https://github.com/pando85/passless/pull/661) integrates P-384 via a pinned prerelease Git revision for CI only, keeps new-registration opt-in, shares COSE encoding, preserves software format v2 in storage and validates backup algorithm/version/scalar. Switch to released crates and commit the regenerated lockfile before merge. Do not mix legacy writers with new-format records.
- PL-04: #660's Rust and pre-commit CI passed. PL-01: ordinary Rust and pre-commit CI passed at 17f2bea; RFC 9980 write interoperability remains blocked.

### P-384 integration evidence (2026-12-05)

- [Passless#661](https://github.com/pando85/passless/pull/661) integrates opt-in P-384 in human and agent registration, shared COSE encoding, versioned storage and portable backups. The temporary git revision must be replaced with a released soft-fido2 version and the lockfile regenerated before merge.
- First integration CI exposed existing OpenSSH reliance on implicit EdDSA acceptance. Preserve that legacy software behavior by explicitly advertising Ed25519; keep the tightened algorithm policy and TPM advertisement unchanged. Corrected agent test fixtures and rerun all CI. This is a compatibility correction, not a P-384 default change.
- [soft-fido2#194](https://github.com/pando85/soft-fido2/pull/194) now includes resident/nonresident MakeCredential/GetAssertion tests with independent OpenSSL SHA-384 DER verification. Corrected the test configuration to disable forced resident keys when exercising the nonresident path. Rust workflow [47538486786](https://github.com/pando85/soft-fido2/actions/runs/47538486786) passed; final batch compatibility remains to be checked.
- Added a dedicated real-GnuPG P-384 pass storage workflow to exercise both decryption backends, fresh reloads and counter updates. It uses classical OpenPGP and is independent of the RFC 9980 write blocker. Await CI before claiming storage interoperability.
- PL-04 initial redaction [Passless#660](https://github.com/pando85/passless/pull/660) passed Rust and pre-commit. PL-01 ordinary Rust CI passed after formatting fixes, but RFC 9980 new ciphertext remains blocked.

### Evidence update (2026-12-06)

- SF-03: [soft-fido2#194](https://github.com/pando85/soft-fido2/pull/194) at 2a3c0e4 passed Rust, pre-commit and FIDO batch compatibility, including resident/nonresident CTAP ceremonies verified with OpenSSL. PL-03: [Passless#661](https://github.com/pando85/passless/pull/661) at 4396c38 passed Rust, pre-commit and dedicated P-384 pass storage interoperability. Keep the upstream release/lockfile gate, and distinguish the test harness from real browser/RP compatibility for new algorithms.
- SF-02: [soft-fido2#195](https://github.com/pando85/soft-fido2/pull/195) adds feature-gated ML-DSA-44/65 software provider and explicit registration configuration, distinct format versions v3/v4 (v2 is P-384), GetInfo, malformed/cross-format rejection, resident/nonresident CTAP ceremonies and message-length checks. Stacked on #193, independent of the P-384 branch until reconciled. This is experimental; CI, FIPS known-answer vectors, independent verification, actual HID fragmentation and browser/RP interoperability remain gates.
- PL-01: no change to the RFC 9980 write blocker; ordinary Rust CI is green. PL-04: first redaction PR #660 is green, full exposure audit and inventory remain open.

- SF-02 validation: [soft-fido2#195](https://github.com/pando85/soft-fido2/pull/195) at b6d105d passed Rust, pre-commit and batch compatibility, including ML-DSA-44/65 resident/nonresident MakeCredential/GetAssertion ceremonies using the RustCrypto verifier. Follow-up 7be2638 routes the same ceremonies through the production CTAPHID handler (INIT, fragmentation, reassembly and truncated-response rejection), and adds a mandatory dedicated OpenSSL verification job using RFC 9881 SubjectPublicKeyInfo and pure ML-DSA, including tampered-message rejection. The [dedicated OpenSSL job](https://github.com/pando85/soft-fido2/actions/runs/47625445998/job/146005775853) passed at 7be2638, covering both parameter sets and resident/nonresident ceremonies, independent packed attestation/assertion verification, tampered messages and truncated response rejection. Clippy and ordinary Rust tests passed; rustfmt was corrected in c22dde4 and the new revision awaits full CI. This is in-memory CTAPHID framing, not a Linux UHID or real-browser test. Official FIPS vectors and security review remain gates.

- Combined implementation: [soft-fido2#196](https://github.com/pando85/soft-fido2/pull/196) reconciles both validated branches with both parents retained; it is the proposed integration candidate, not an instruction to merge the overlapping PRs independently. #195's formatting follow-up c22dde4 completed all CI successfully. [Passless#662](https://github.com/pando85/passless/pull/662) stacks the experimental ML-DSA integration on the classical milestone, with build/runtime opt-in, v3/v4 storage and backup validation, agent registration and real pass backend regression tests. Await combined CI. The pass test deliberately uses classical OpenPGP encryption and does not resolve PL-01. No release or merge has been performed; replace Git pins with released crates and regenerate the lockfile before release.

- Release integration (2026-12-06): soft-fido2 #196 merged and [v0.21.0](https://github.com/pando85/soft-fido2/releases/tag/v0.21.0) published successfully. Passless #662 includes #661 and passed all pre-release integration CI at 0faa0c5. The consolidated Passless PR now uses all four registry crates at 0.21.0; Cargo resolved the dependencies and generated the lockfile in [CI](https://github.com/pando85/passless/actions/runs/47631519774), committed at 05e9cf8 with locked interop tests. Await final registry-based CI. The earlier Git-pinned #661 is superseded by #662; do not merge both independently. Experimental production-use gates and the RFC 9980 write blocker remain unchanged.

## 5. Migration of registered passkeys

Re-encrypting a private key does not change its signature algorithm or replace the public key held by an RP. No unilateral conversion is possible.

For an RP that supports PQ algorithms, establish a recovery path first, create a new credential using the RP's supported registration ceremony, verify login with the new credential, and then explicitly revoke the old RP-side credential and remove its local record as appropriate. Do not overwrite or delete the only usable credential. CTAP discoverable replacement semantics for the same RP/user may require a separate authenticator instance/store during transition; validate this workflow before recommending it. Do not change credential uniqueness rules based on a draft.

Where PQ registration is unavailable, consider a tested P-384 or RSA-3072 replacement if the RP accepts it and it addresses the assessed threat. Otherwise retain the classical credential for continuity and mark it pending; after a credible breach prioritize affected credentials, privileged accounts and recovery paths, and follow the RP's incident instructions. Never describe a classical replacement as PQ-safe. Do not automate web logins or revocations in this phase. Track future WebAuthn algorithm-policy work separately.

## 6. Validation and release gates

| Area | Required evidence |
| --- | --- |
| Cryptography | FIPS 204 known-answer/negative tests, independent implementation verification, exact COSE public key and signature encoding, randomness and secret-handling review |
| CTAP | GetInfo consistency, selection order, mandatory features for claimed version, UP/UV, PIN protocols unchanged, attestation/assertion, resident replacement rules, malformed and oversized messages |
| Interoperability | Actual Linux Chrome/Chromium, Firefox and libfido2 tests, independent RP/server with P-384, evaluated RSA if implemented, ML-DSA and legacy-only RP; record versions, results and unsupported paths |
| Incident response | Redacted local inventory, no transcript leakage, registration policy rejection, recovery and user-confirmed RP revocation workflows |
| Storage | RFC 9980 packet evidence, GnuPG/pass round trip, backend matrix, all-recipient enforcement, Git sync/recovery, multi-client fixtures |
| Compatibility | Old serialized credentials, existing signatures, backup/restore, old/new software coexistence and safe downgrade limitations, TPM regression tests |
| Agent security | Existing policy, revocation, replay, cancellation, approval and audit regression suites; PQ ceremonies within bounded transport |
| Quality | CI, fuzzing, resource/latency measurements against baseline, independent security review; no unexplained failures |

Use official FIDO conformance tools where accessible; document actual results and any unavailable certification tooling. Passing local tests is not FIDO certification. Do not claim a new CTAP version solely because a new signature algorithm works. If optional algorithms or policies conflict with normative behavior, disable them for the affected profile until resolved.

Rollout: (1) crypto-agility refactor and local inventory/redaction; (2) opt-in P-384 classical milestone after end-to-end tests, plus RSA only if its separate evaluation passes; (3) independently ship verified PQ storage support; (4) experimental PQ registration opt-in after end-to-end tests; (5) promote to supported optional feature after compatibility and security review; (6) reconsider defaults only after real ecosystem adoption and documented upgrade/recovery path. These independent milestones need not wait for each other. No calendar-based commitment to default changes.

Rollback: disable new PQ registrations without disabling authentication of existing PQ credentials. Do not automatically revert encryption to classical, replace credentials, or downgrade on-disk formats. Keep a compatible build and verified key backups available. Old binaries unable to sign PQ credentials are not a viable rollback for those credentials.

## 7. Definition of done and deferred items

- [ ] SF-01: shared crypto-agility implementation merged and reviewed.
- [ ] PL-01: OpenPGP capability matrix with reproducible tests.
- [ ] SF-02: released soft-fido2 with validated optional ML-DSA signatures.
- [ ] SF-03: released P-384 support and documented RSA evaluation.
- [ ] PL-02: safe, auditable PQ pass backend and migration procedure.
- [ ] PL-03: released classical and PQ milestones preserving human/agent and legacy behavior.
- [ ] PL-04: exposure-aware audit, diagnostic redaction and incident rotation guidance.
- [ ] VAL-01: end-to-end evidence, security review, migration and recovery rehearsal.
- [ ] REL-01: documented opt-in, compatibility matrix and accurate security/conformance claims.

Deferred: native and portable TPM migration, alternative hardware providers, future standards-based PQ PIN/UV agreement, WebAuthn algorithm upgrade protocol, and any formally standardized hybrid WebAuthn signature schemes. Re-evaluate each independently once the initial software/pass migration is delivered.

Open decisions to resolve with evidence: crypto library and version; final backend capability baseline; exact serialized key version strategy; non-resident and ML-DSA-87 transport feasibility; strict policy UX; supported browser/RP versions; access to official FIDO conformance tools. These are implementation gates, not assumptions of compatibility.
