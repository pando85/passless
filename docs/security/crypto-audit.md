# Local cryptographic audit

Run against the configured human store while Passless and competing writers are stopped:

```sh
systemctl --user stop passless
passless crypto audit
passless crypto audit --inspect-credentials
passless crypto audit --inspect-credentials --by-rp --output json
systemctl --user start passless
```

The default counts candidate credential files and inspects binary OpenPGP packet
headers only. Explicit inspection reads credential metadata, using the local GPG
binary even when the daemon uses GPGME; it may prompt for unlock. The audit never
initializes, writes, rotates, deletes, re-encrypts or syncs credentials. GPG may
update its own runtime cache. No private keys, public keys, account identifiers,
credential IDs or paths are printed. RP names are opt-in and sensitive. JSON
and text contain the same scope, capabilities, limitations and recommendations.

The first version covers one configured human pass/local store; separate agent
stores, TPM, PIN data, historical Git copies, backups, effective recipient
resolution and full ciphertext validation are not assessed. Candidate hybrid
packet headers are not proof of post-quantum security. Unreadable/unknown
entries and skipped files are explicit; at most 10,000 directory entries and
1 MiB per file are examined, with a 64 KiB decrypted-output cap. This is not a
complete security assessment or a credential/key integrity check.

## Improve security

Enable P-384 with `[security] enable_p384 = true` for stronger classical
registration. ML-DSA additionally requires a build with
`experimental-ml-dsa` and `enable_ml_dsa = true`. Official release binaries
are built with all features. Restart after config changes. Neither flag forces
the RP to choose the algorithm. Register replacement passkeys on each RP,
verify the new algorithm and sign-in, then revoke the old key at the RP.
Keep recovery credentials and update all shared-store clients first. Never
delete a working passkey to force rotation.

Prefer the encrypted pass backend to plaintext local storage. Protect GPG
keys and backups, use full-disk encryption, and minimize historical ciphertext
exposure. RFC 9980 writing is still blocked; no automatic migration or
end-to-end PQ claim. Re-encryption cannot revoke previously copied ciphertext.

The storage interoperability CI also runs the audit against a disposable GPG
keyring and real serialized P-384 credentials, asserting that neither encrypted
files nor sensitive account data are modified or disclosed.
