# Local cryptographic audit

Run against the configured human store while Passless and competing writers
(including password-store/Git sync) are stopped:

```sh
systemctl --user stop passless
passless crypto audit
passless crypto audit --inspect-credentials
# Optional: identify which sites need replacement (sensitive output).
passless crypto audit --inspect-credentials --by-rp --output json
systemctl --user start passless
```

The default counts candidate credential files and inspects binary OpenPGP packet
headers only. Explicit inspection reads credential metadata, using the local GPG
binary even when the daemon uses GPGME; it may prompt for unlock. The audit never
initializes, writes, rotates, deletes, re-encrypts or syncs credentials. GPG may
update its runtime cache; the audit also acquires a runtime lock. No private keys,
public keys, account identifiers, credential IDs or paths are included in the
report. RP names are opt-in and sensitive. Keep grouped reports local.

Files of an [encrypted local store](../ENCRYPTED_LOCAL_STORE.md) are counted as `local_encrypted`; the
audit does not open them, so their signature algorithms stay `not_inspected`.

## How to improve security

Follow the recommendations in the report, in this order:

| Finding | Action |
| --- | --- |
| Skipped, unreadable or unknown entries | Resolve access errors and verify formats with trusted clients. Rerun the audit; never delete an unreadable credential just to clear a finding. |
| Suspected private-key exposure | Revoke the affected passkey at its relying party (RP), replace it from a trusted device, and investigate Git clones, remotes and backups. If account compromise is possible, also review active sessions and recovery methods. |
| Local plaintext store | Prefer the encrypted pass backend; use a protected GPG key, restrictive file permissions, full-disk encryption and protected backups. Plan and test migration before removing the old store. |
| Classical OpenPGP recipients | Protect the existing key and verify the actual recipients. Do not claim PQ encryption or migrate to experimental formats until RFC 9980 write/read interoperability and all-recipient policy are validated. |
| Classical signatures | ES256/Ed25519 are not automatically compromised. Enable P-384 for stronger classical registration where supported, prioritizing privileged and long-lived accounts. |
| Experimental ML-DSA | Test only with compatible clients and RPs, and retain an independent recovery credential. Do not rely on it as the sole production login. |

### Enable stronger registration

In your existing `~/.config/passless/config.toml`, merge the following into the
existing security section (do not duplicate the table):

```toml
[security]
enable_p384 = true
disable_core_dumps = true
check_mlock = true
```

The memory-lock setting checks capability; it does not prove every secret buffer
is locked. Protect swap and keep backup/export disabled unless needed.

For experimental PQ testing only, add `enable_ml_dsa = true` to the same section.
ML-DSA requires a build with `experimental-ml-dsa` (included in all-features
release builds). Confirm `ml_dsa_compiled` in the audit rather than assuming
every distribution package enables it.

```sh
passless config check
systemctl --user restart passless
```

P-384 is classical, not quantum-resistant. The flags permit new algorithms;
they do not force the RP/browser to select one or change existing keys.

### Replace a passkey safely

1. Update every client that reads/writes the same store. Ensure a working
   independent recovery method exists.
2. Sign in to the RP's account security settings and register a **new** passkey.
3. Test sign-in using the new credential before removing anything.
4. Stop writers and rerun `passless crypto audit --inspect-credentials --by-rp`.
   Confirm the expected algorithm count increased; an RP can still select a
   classical fallback. If ambiguous, verify the specific registration at the RP.
5. Once verified, revoke the old passkey at the RP and remove the obsolete local
   credential using normal credential management. Rerun the audit and resume the
   service. Never delete the only working credential.

A passkey cannot be converted in place: the RP has the original public key.
Re-encrypting its storage also does not change the signing algorithm or protect
historical ciphertext already copied elsewhere. Review retained backups and
Git history separately; revocation at the RP is what invalidates the old key.

## Scope and interpretation

- One configured human pass/local store only. Separate agent stores, TPM, PIN
  data, Git history, backups, effective recipient resolution and full
  ciphertext validation are not assessed.
- Counts are candidate files, not proof of usable credentials. A complete scan
  means no skipped or unreadable candidate was encountered; unknown metadata
  or packet hints can still remain. A scan without explicit inspection cannot
  establish signature algorithms.
- Candidate hybrid packet headers are not proof of post-quantum security.
  Mixed classical/hybrid recipients still expose a classical decryption path.
- At most 10,000 directory entries and 1 MiB per file are examined, with a
  64 KiB decrypted-output cap. Do not run against a concurrently modified or
  untrusted directory tree; the lock coordinates cooperating local writers.
- Text and JSON include recommendations and configured host-hardening flags;
  those flags are not runtime attestation. This is not a full security or
  credential/key integrity assessment.

The storage interoperability CI runs the audit against a disposable GPG keyring
and real serialized P-384 credentials, asserting that encrypted files remain
unchanged and sensitive account data is not disclosed.
