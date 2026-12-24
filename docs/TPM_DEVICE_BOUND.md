# Device-bound TPM keys

> **Status: Experimental.** Tested with software TPMs (swtpm) and one hardware TPM (STMicroelectronics,
> TPM 2.0 revision 1.38).

With `device_bound`, the TPM backend generates each credential's signing key inside the TPM with the
attributes `fixedTPM` and `fixedParent`. The key signs inside the TPM, and the TPM refuses to
duplicate it to another one, whatever the caller knows.

| | Legacy TPM backend | [Portable](TPM_PORTABLE.md) | Device-bound |
|---|---|---|---|
| Signing key in host memory | yes | no | no |
| Works on another TPM | no | yes, with the recovery seed | no |
| Provisioning | none | `passless tpm provision` | none |
| Persistent TPM handle | none | `0x81000001` | none |

## Usage

```bash
passless --backend-type tpm --tpm-device-bound --tpm-path ~/.local/share/passless/tpm-device
```

or `PASSLESS_TPM_DEVICE_BOUND=true`, or in the configuration:

```toml
backend_type = "tpm"

[tpm]
path = "/home/user/.local/share/passless/tpm-device"
device_bound = true
```

An isolated agent profile accepts `device_bound = true` in `[agents.profiles.<id>.storage.tpm]`.
`device_bound` and `portable` exclude each other.

Use a storage directory of its own: credentials that another TPM mode created do not work in this one,
and `passless tpm migrate` does not convert them. Register new passkeys instead.

## There is no backup

Clearing the TPM or losing the machine destroys every credential. **Register a second authenticator at
each site.**

## How it works

- The parent is an ECC P-256 storage key that the TPM derives from its owner seed. It is derived again
  for each operation and flushed after it, so nothing stays in the TPM.
- Credential metadata and PIN state are sealed to this TPM, as in the legacy backend.
- The provider ID in stored credentials is `tpm-device-v1`.

## Limits

- ES256 only.
- Keys have an empty TPM `authValue`, as in the portable backend. They cannot be copied, but a process
  that can use the TPM and read the storage directory can sign with them on this machine.
