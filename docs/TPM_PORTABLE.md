# Portable TPM Backend

> **Status: Experimental.** The portable TPM backend is new and has only been validated against
> software TPMs (swtpm). Cross-vendor hardware TPM interoperability has not been tested. Do not
> rely on it as the sole backup for high-value credentials without independent offline backups.

## Overview

The portable TPM backend stores WebAuthn credential signing keys as **TPM-resident, non-exportable
objects** that can be synchronized across multiple TPMs provisioned from the same recovery seed.

This differs fundamentally from the legacy TPM backend:

| | Legacy TPM backend | Portable TPM backend |
|---|---|---|
| Signing key lifetime | Generated in software, sealed to device-local TPM primary | Generated inside the TPM, never leaves the TPM in plaintext |
| Key material in host memory | Present after unseal (cached for credential lifetime) | Never present — signing happens inside the TPM via `TPM2_Sign` |
| Portability | Bound to the device that created the seal | Portable across any TPM provisioned from the same recovery seed |
| Storage parent | Transient device-local ECC P-256 primary (`fixedTPM=true`), RSA in older versions | Persistent ECC P-256 parent at handle `0x81000001` (`fixedTPM=false`) |
| Sync model | None — credentials are device-local | Sync the on-disk credential directory (e.g. via `pass`, git, syncthing) |

The portable backend is selected with `--backend-type tpm --tpm-portable`.

## Provisioning

Before the portable backend can be used, a **portable parent** must be provisioned on each TPM.
The parent is derived deterministically from a 32-byte (256-bit) recovery seed, so every TPM
provisioned with the same seed ends up with an identical parent key at persistent handle
`0x81000001`.

### Commands

```bash
# Generate a fresh random seed, print it ONCE, and provision the parent
passless tpm provision --generate

# Provision with a seed read from a file (hex-encoded, 64 chars)
passless tpm provision --seed-file seed.hex

# Provision with a seed piped from stdin (e.g. from password-store)
pass show fido2/seed | passless tpm provision --seed-stdin

# Interactive prompt (seed is not echoed)
passless tpm provision

# Show provisioning status
passless tpm status

# Remove the provisioned parent (requires --confirm)
passless tpm remove --confirm
```

All commands accept `--tpm-path PATH` and `--tpm-tcti TCTI` to target a specific TPM.

### Seed input

The recovery seed is a 32-byte value encoded as 64 hexadecimal characters. It is accepted through
exactly four channels — never as a positional or regular CLI argument:

1. `--generate` — the authenticator generates 32 random bytes via the OS CSPRNG, prints the hex
   seed to stderr exactly once, and warns that it will not be shown again.
2. `--seed-file PATH` — the hex seed is read from the first line of the file at `PATH`. A warning
   is printed if the file has group or other permissions set (recommend `chmod 600`).
3. `--seed-stdin` — the hex seed is read from stdin. Useful for piping from `pass` or other
   secret stores: `pass show fido2/seed | passless tpm provision --seed-stdin`.
4. Interactive prompt via `rpassword` — the seed is read without echo.

`--generate`, `--seed-file`, and `--seed-stdin` are mutually exclusive.

### What provisioning does

1. Derives an ECC P-256 private scalar and seed value from the recovery seed using HKDF-SHA256
   (salt `passless.portable.v1`, info labels `parent-ecc-key` and `parent-seed-value`).
2. Wraps the sensitive material using the TPM's storage primary as an import parent
   (`TPM2_Import` with ECDH+KDFe+KDFa+AES-128-CFB+HMAC).
3. Loads and persists the imported parent at owner-hierarchy persistent handle `0x81000001`.
4. Writes `portable_parent.json` into the storage directory containing the parent's public area,
   name, and persistent handle (used for verification and to detect an unprovisioned state).

Provisioning refuses to overwrite an existing parent. To re-provision, run
`passless tpm remove --confirm` first. All portable stores of the machine share the parent: after the
removal their passkeys open again only after the same seed is provisioned, so make sure that you have it.

## Configuration & running

The portable backend is activated by combining `--backend-type tpm` with `--tpm-portable`:

```bash
# Hardware TPM
passless --backend-type tpm --tpm-portable --tpm-tcti device:/dev/tpmrm0

# swtpm (software TPM for testing), over TCP: a Unix socket (`swtpm:path=...`) does not work
passless --backend-type tpm --tpm-portable \
    --tpm-tcti "swtpm:host=localhost,port=2321"
```

Equivalent environment variables:

| Variable | Purpose |
|---|---|
| `PASSLESS_BACKEND_TYPE` | Must be `tpm` |
| `PASSLESS_TPM_PORTABLE` | Set to `1` / `true` to enable portable mode |
| `PASSLESS_TPM_PATH` | Storage directory (default: `~/.local/share/passless/tpm`) |
| `PASSLESS_TPM_TCTI` | TCTI connection string (default: `device:/dev/tpmrm0`) |

TOML configuration:

```toml
[tpm]
path = "/home/user/.local/share/passless/tpm"
tcti = "device:/dev/tpmrm0"
portable = true
```

If the portable parent is not provisioned, the authenticator refuses to start with:

```
TPM portable parent is not provisioned. Run: passless tpm provision
```

## Recovery seed

The recovery seed is the single secret that controls the ability to provision new TPMs into the
portable credential set. Treat it with the same care as a master password.

### Backup expectations

- The seed is shown exactly once when `--generate` is used. Write it down on paper or store it
  in an offline password manager / safe.
- There is no way to recover the seed from a provisioned TPM. The TPM holds only the derived
  parent key material, not the seed itself.
- Anyone who obtains the seed can provision a new TPM and, given a copy of the synced credential
  directory, load and use every credential.

### Consequences of loss

If the recovery seed is lost and all provisioned TPMs are destroyed:

- New TPMs cannot be provisioned with the same parent.
- Existing synced credential blobs become unusable — they are sealed under a parent that no
  longer exists and cannot be reconstructed.
- You must re-register fresh passkeys at every relying party.

### Consequences of compromise

If an attacker obtains the recovery seed:

- They can provision their own TPM with the identical parent.
- If they also obtain a copy of the synced credential directory (e.g. from a git remote, backup,
  or synced filesystem), they can load and sign with every credential.
- There is no per-device cryptographic revocation: all devices provisioned from the same seed
  share the same parent, and the TPM cannot distinguish "authorized" from "cloned" parents.

### Rotation

Rotating the recovery seed requires:

1. Provisioning a new parent under the new seed (`passless tpm remove --confirm`, then
   `passless tpm provision --generate` with the new seed).
2. Re-registering every passkey at every relying party (the old credential blobs are sealed
   under the old parent and cannot be re-sealed without the old seed).

There is no in-place migration of credential blobs between parents.

## Threat model

### Protects against

- **Offline theft of synced credential files without the recovery seed and without a provisioned
  TPM.** The credential blobs are encrypted with AES-GCM under a key that is itself sealed to the
  portable parent. Without the parent (which requires the seed to import), the blobs are opaque.
- **Extraction of newly-generated signing keys from host memory.** The signing private key is
  generated by `TPM2_Create` inside the TPM and is never returned to the Passless process or to
  `soft-fido2` host memory. Signing is performed by `TPM2_Sign` inside the TPM; only the
  signature is returned.
- **Cold-boot, swap, and core-dump leakage of signing keys.** The signing key does not exist in
  process memory at any point. Passless still applies `mlockall`, core-dump prevention, and
  `PR_SET_DUMPABLE=0` as defense in depth for other sensitive material.
- **Copying a credential blob to a TPM that does not have the portable parent.** `TPM2_Load`
  will fail because the inner wrapper cannot be unwrapped without the parent's storage seed.
- **Exposure of opaque backup blobs.** Backed-up `.tpm` files reveal only the encrypted payload
  and the TPM public/private blobs; they do not reveal the signing key or the metadata AES key
  without the portable parent.

### Does NOT protect against

- **Recovery seed compromise combined with credential blob theft.** An attacker with both can
  provision a TPM and load every credential.
- **Full compromise of a provisioned machine.** An attacker who can invoke the authorized
  Passless process on a machine with a provisioned TPM can make it sign arbitrary messages.
- **Malicious kernel or firmware.** The kernel mediates access to `/dev/tpmrm0`; a compromised
  kernel can impersonate the TPM or intercept commands.
- **Revocation of a provisioned device.** There is no mechanism to revoke one device's parent
  without rotating the seed for all devices. All provisioned TPMs are cryptographically
  equivalent.
- **Rollback of synced metadata.** An attacker who can replace synced credential files with
  older versions can replay old credentials. The backend does not track a global monotonic
  version.
- **Loss of all provisioned TPMs combined with loss of the recovery seed.** Total, unrecoverable
  credential loss.

## Migration & compatibility

### Legacy TPM credentials

> **Deprecation notice:** The legacy sealed-software TPM format is superseded by the portable
> format. New deployments should use `passless tpm provision` followed by `passless tpm migrate`
> to move existing credentials to the portable format. Legacy support is retained — legacy
> credentials remain readable and migratable — but the legacy format is no longer recommended.

Credentials created with the legacy (non-portable) TPM backend remain fully readable. The legacy
backend seals each credential under a device-local primary (`fixedTPM=true`, `fixedParent=true`);
those sealed files are not converted to the portable format unless you migrate them.

The legacy backend also opens its files while the TPM is in dictionary-attack lockout, for example
after too many wrong PINs for disk encryption. In portable mode a lockout stops all passkeys.

#### Files of older versions

Older versions of Passless sealed under an RSA primary, which some hardware TPMs take seconds to
derive for each file they open or write. Those files still open, but slowly, and not in lockout. Each
one gets the new, faster ECC primary when it is written again: a discoverable passkey at its next
sign-in, unless the signature counter is constant, and the PIN state when its counters change. On a
TPM without the curve P-256, Passless still seals under the RSA primary and logs a warning.

#### Going back to an older version

Copy the storage directory before you upgrade. v0.33.0 and older versions cannot open files written
since the upgrade:

- New passkeys, and those used to sign in since, fail with `Failed to load sealed object` in the log.
  After some of these errors the older version may not open its own files either, until you restart it.
- If the PIN state was written since, set the PIN again right away. The older version does not ask for
  one until then.

To go back, stop Passless, restore the copy and start the older version. Passkeys registered since the
copy are not in it. The files that the older version cannot open are not damaged: the newer version
still opens them.

Sites that check the [signature counter](SIGNATURE_COUNTER.md) refuse the older version for passkeys
that signed in with the newer one: v0.33.0 and older versions count up by one from the counter in the
copy, while newer ones follow the clock by default. With a newer version these passkeys work again, also
from the copy.

### Portable format

The portable backend uses a new on-disk format:

- Credential signing keys are stored as opaque `TpmKeyMaterial` JSON blobs containing the
  `TPM2B_PUBLIC`, `TPM2B_PRIVATE`, and uncompressed COSE public key.
- Credential metadata is sealed under the portable parent (not the device-local primary), so
  sealed records are portable.
- The provider ID is `tpm-portable-v1` with format version `1`.

### Migrating legacy credentials

Legacy ES256 credentials can be migrated in-place to the portable format without re-registering
at relying parties. The credential ID and public key are preserved, so existing RP registrations
continue to work.

**Preconditions:**

- A portable parent must be provisioned first (`passless tpm provision`).
- Passless must not run with this storage directory: stop it first (`systemctl --user stop passless`).
  `migrate` and `remove` refuse to start otherwise. Run them as the user of Passless, in a normal login
  session: with `sudo`, or without `XDG_RUNTIME_DIR`, they do not notice that Passless runs.
- Ed25519 passkeys and [device-bound](TPM_DEVICE_BOUND.md) ones cannot be migrated and do not open with
  `portable = true`: register new passkeys at those sites before you switch.

```bash
# Preview what would be migrated (no disk changes)
passless tpm migrate --all --dry-run

# Migrate all legacy ES256 credentials
passless tpm migrate --all

# Migrate a single credential by hex ID
passless tpm migrate --credential-id <HEX_ID>

# Use a custom backup directory (default: {storage_dir}/.backup)
passless tpm migrate --all --backup-dir /path/to/backups
```

**Behavior:**

- The legacy record is backed up to `{storage_dir}/.backup/{rp_id}/{cred_id_hex}.tpm` before
  being replaced with the portable record.
- Migration is idempotent: running it again on already-migrated credentials reports them as
  "already portable" and makes no changes.
- At the end, each record is read back and signs once. What the command reports is what it found then:
  each passkey that is not portable is listed with the reason, and the command ends with an error.
- The command works on the default directory. For another one, such as that of an agent profile, add
  `--tpm-path PATH`.
- `--dry-run` lists candidates without modifying any files, also while Passless runs.

Afterwards start Passless with `portable = true`.

**Caveats:**

- **ES256 only.** EdDSA (Ed25519, COSE algorithm `-8`) credentials cannot be migrated and must
  be re-registered at the relying party.
- **Signature counter.** The migrated record keeps its counter. Do not switch to a constant counter with
  the migration: relying parties that enforce monotonic counters may then refuse the credential.
- **Prior plaintext exposure.** The legacy software key existed in plaintext on disk before
  migration. Non-exportability is guaranteed only from migration onward.
- **Rollback.** Restore the backup file from `.backup/{rp_id}/{cred_id_hex}.tpm` to the
  original path to revert to the legacy record.

### Passkeys that do not open

The two kinds of records do not open in the other mode. Passless tells it in its log and in the
notification at the sign-in, and does not delete such a passkey:

```mermaid
flowchart TD
    A[A passkey does not open] --> B{Made for}
    B -->|the portable TPM, and Passless runs without portable = true| C[Start it with portable = true]
    B -->|this TPM, and Passless runs with portable = true| D[Stop Passless, run<br/>passless tpm migrate --all]
    B -->|another recovery seed, or the file is damaged| E[Provision that seed,<br/>or restore the file]
```

- **Another recovery seed.** Stop Passless, run `passless tpm remove --confirm` and
  `passless tpm provision` with the seed that the passkey was made with. Passkeys made with the present
  seed do not open then, so move their files elsewhere first.
- **A damaged file, or a lost seed.** Restore the file from a backup. If there is none, the passkey is
  lost: stop Passless, delete `{storage_dir}/{rp_id}/{cred_id_hex}.tpm` and register again at the site.
- **EdDSA.** `migrate` cannot convert these. Start Passless without `portable = true` to use or delete
  them.

#### After a migration with an older version

v0.35.1 and older versions also migrated while Passless was running. A sign-in at that moment could
write the old record again, and the command reported the passkey as migrated all the same. It is not
lost: the old record still has its key. To check and repair it:

1. Stop Passless.
2. Run `passless tpm migrate --all`. It lists what it migrates now, and reads all passkeys back.
3. Start Passless with `portable = true`.

If a passkey is listed as failed, run the command again first: perhaps the TPM did not answer. If it still
fails, copy its present file to another place, restore the one from `{storage_dir}/.backup` and run the
command again. Do not delete it.

### Portable PIN state

In portable mode, PIN state (PIN value, retry counter, lockout) and `cred_random` (hmac-secret
state) are sealed under the portable parent (`fixedTPM`/`fixedParent` clear), so they roam with
the seed. PIN state provisioned on one TPM can be unsealed on another TPM provisioned from the
same seed.

In legacy mode, PIN state remains sealed under the device-local hierarchy primary
(`fixedTPM`/`fixedParent` set) and does not sync across TPMs. Portable and legacy PIN blobs
coexist on the same TPM.

### Agent-mode portable storage

Agent TPM profiles accept a `portable = true` flag in the agent configuration. When enabled, the
agent factory builds the portable storage adapter with `TpmCredentialKeyProvider` and portable PIN
storage. The flag defaults to `false` (legacy device-local behavior). This is an acceptable
breaking change because the agent configuration was unreleased at the time of introduction.

```toml
[agent.profiles.my-tpm]
backend-type = "tpm"
tpm-portable = true
```

### On-disk layout

Both backends use the same directory layout: `{storage_dir}/{rp_id}/{cred_id_hex}.tpm`. The
portable backend additionally writes `portable_parent.json` at the storage root. Note that the
directory and file names expose the RP ID and credential ID in the clear on the filesystem; this
is a known limitation shared with the legacy backend.

## Signature counter

By default the counter follows the clock, so devices that share a credential and do not see each
other's sign-ins all count upwards. Every device must use that default and have the right time. See
[Signature counter](SIGNATURE_COUNTER.md).

Do not use `signature_counter = "increment"` for a credential on several devices: if device A counts
to 42 and device B to 17, strict relying parties reject device B as a clone.

Earlier versions of this page recommended `--constant-signature-counter`. Credentials that have used
it since their first sign-in keep working with it. It can be removed, on all devices at once.

## Known limitations

- **ES256 only.** The TPM key provider supports COSE algorithm `-7` (ECDSA P-256 / SHA-256)
  exclusively. EdDSA (Ed25519, COSE algorithm `-8`) is not implemented — the TPM 2.0 command set
  used here does not expose an EdDSA signing path in the current `tss-esapi` binding.
- **Empty `authValue` on parent and child keys (pre-1.0 limitation).** The portable parent and
  child signing keys use an empty TPM `authValue`. A seed-derived `authValue` is not feasible
  because the seed is not available at runtime (provision-once model). Security relies on seed
  secrecy combined with TPM sealing/non-exportability, reinforced by AAD binding, parameter
  encryption, downgrade protection, and collision/mismatch detection. Per-device `authValue`
  hardening is deferred to post-1.0.
- **Requires TPM 2.0 with ECC P-256 + ECDH.** The portable parent is an ECC P-256 storage key
  imported via `TPM2_Import` using ECDH for seed wrapping. TPMs that lack ECC P-256 or ECDH
  support (some older discrete TPMs, certain firmware TPM configurations) cannot use the
  portable backend.
- **Persistent handle `0x81000001` is hardcoded.** The portable parent occupies owner-hierarchy
  persistent handle `0x81000001`. If another application already uses this handle on your TPM,
  provisioning will fail. There is currently no way to select an alternate handle.
  [Device-bound keys](TPM_DEVICE_BOUND.md) use no persistent handle.
- **EdDSA credentials require re-registration.** The migration tool (`passless tpm migrate`)
  handles ES256 credentials only. EdDSA (Ed25519) credentials must be re-registered at the
  relying party.

## Interoperability matrix

The following matrix tracks tested combinations of TPM implementations for portable credential
portability. A cell means: "a credential generated on TPM A can be loaded and used for signing
on TPM B, given both were provisioned from the same recovery seed."

| Source TPM | Target TPM | Status | Notes |
|---|---|---|---|
| swtpm | swtpm | **TESTED** | `tests/tpm_portable.rs` and `tests/tpm_portable_storage.rs` verify provision, generate, sign, load, seal, and unseal across two independent swtpm instances with the same seed. Wrong-seed TPM correctly fails. |
| Intel PTT (firmware TPM) | Intel PTT | Not yet tested | Same vendor, same firmware implementation. Expected to work; needs validation. |
| Intel PTT | AMD fTPM | Not yet tested | Cross-vendor. May surface differences in ECC key import, marshaling, or algorithm profile. |
| AMD fTPM | AMD fTPM | Not yet tested | Same vendor. Expected to work; needs validation. |
| Firmware TPM (PTT/fTPM) | Discrete TPM (e.g. Infineon, Nuvoton) | Not yet tested | Cross-implementation. Discrete TPMs may have different RSA/ECC key generation profiles. |
| Discrete TPM vendor A | Discrete TPM vendor B | Not yet tested | Highest risk of interoperability issues (different firmware, different algorithm profiles). |

Contributions of test results from hardware TPMs are welcome. Please open an issue or PR with
the TPM vendor, firmware version, and test outcome.
