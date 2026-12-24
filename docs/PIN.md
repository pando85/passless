# PIN

A PIN is optional. Without one, you confirm each use of a passkey with a click on a notification. With
one, you type the PIN in the browser instead.

```bash
passless client pin set 1234
passless client pin change 1234 5678
```

## What it does and what it does not

- It controls the **use** of your passkeys. It helps when somebody uses your open browser for a moment,
  and against programs that can reach the security key but not your files.
- It does **not encrypt** your passkeys. The storage backend protects them: GPG for `pass`, the TPM for
  `tpm`, and file permissions for `local`, which can also [encrypt its files](ENCRYPTED_LOCAL_STORE.md).
- It does not help against somebody who can use your account. Who can write your files can also
  [remove the PIN](#forgotten-or-blocked-pin).
- [Agents](agents/README.md) don't use it. Their own rules say what they may do.

## When it is asked for

| `security.always_uv` | Without a PIN | With a PIN |
|----------------------|---------------|------------|
| `true` (default) | A click | The PIN, for every sign-in and every new passkey |
| `false` | A click | The PIN for every new passkey, and for a sign-in when the site asks to verify you or the passkey is [protected](CRED_PROTECT.md). Else a click |

`passless client` also asks for it, for example to list or delete passkeys.

`pin.enforcement` does not change this table. It decides one rare case: Git brings in a PIN from another
computer in the middle of a request. `never` then still accepts a click, `optional` (default) only with
`always_uv = false`, and `required` refuses. The next request asks for the PIN in any case.

## Limited attempts

You have 8 attempts (`pin.max_retries`). The right PIN gives you all of them back. A restart gives none
back.

```mermaid
flowchart TD
    A[You type a PIN] --> B{Any attempts left?}
    B -->|no| R[Refused: the PIN is blocked]
    B -->|yes| C{Three wrong PINs in a row<br/>since Passless started?}
    C -->|yes| S[Refused: restart Passless]
    C -->|no| D{Use up one attempt<br/>and save that}
    D -->|cannot save| E[Refused: the PIN is not compared<br/>and no attempt is used up]
    D -->|saved| F{Is it the right PIN?}
    F -->|yes| G[Accepted: all attempts are back]
    F -->|no| H[Refused: the attempt stays used up]
```

**After three wrong PINs in a row**, even the right one is refused until you restart Passless. This is a
rule for all security keys. For a USB key you unplug it, and browsers may tell you to do that. Here:

```bash
systemctl --user restart passless
```

**When no attempts are left**, the PIN is blocked, and you have to [remove it](#forgotten-or-blocked-pin).
With `pin.auto_lock_timeout` you can wait instead: after that many seconds you have all attempts again. A
restart does not make the wait shorter. The default, 0, turns this off. A short time also gives somebody
who guesses more attempts.

## What you see and what to do

| What you see | What it means | What to do |
|--------------|---------------|------------|
| Wrong PIN | One attempt is used up | Try again |
| "Passless must be restarted to use the PIN", or the browser asks you to insert the key again | Three wrong PINs in a row | `systemctl --user restart passless` |
| The PIN is blocked, or the key is locked | No attempts are left | [Remove the PIN](#forgotten-or-blocked-pin) |
| "Passless can't read its PIN state" | Passless refuses everything, because a PIN may be set | [See below](#the-pin-state-cant-be-read) |
| User verification (UV) is blocked | You have no PIN, and answered too many notifications with **Deny** | `passless client pin uv-reset` |

## Forgotten or blocked PIN

You can remove the PIN without the old one. **Your passkeys stay.** Until you set a new PIN, a click is
enough to use them, so set it at once.

> [!WARNING]
> You don't need `passless client reset` for this. It removes the PIN, but it also deletes **all your
> passkeys**.

Stop Passless first. While it runs, it refuses everything when the file is missing.

**pass**

```bash
systemctl --user stop passless
pass rm fido2/pin_state
rm ~/.password-store/fido2/pin_retries.local.gpg
systemctl --user start passless
passless client pin set 5678
```

If the store is in Git, `pass rm` also commits. Passless commits and pushes the new PIN, unless you turned
off `git_sync` or `git_auto_push`.

Other computers with the same store get the new PIN with `pass git pull`. Passless follows it there
without a restart. If the PIN was blocked there too, stop Passless there, remove
`pin_retries.local.gpg` and start it again.

**local**

```bash
systemctl --user stop passless
rm ~/.local/share/passless/local/pin_state.json
systemctl --user start passless
passless client pin set 5678
```

**tpm**

```bash
systemctl --user stop passless
rm ~/.local/share/passless/tpm/pin_state.json.tpm
systemctl --user start passless
passless client pin set 5678
```

With the [portable TPM backend](TPM_PORTABLE.md) the file is `pin_state.json.tpm.portable`.

## The PIN state can't be read

Reasons are a GPG key or a TPM that is not available, wrong permissions, or a damaged or missing file.
The log names the file:

```bash
journalctl --user -u passless -n 50
```

Passless works again when it can read the file, without a restart. It tries the same file again after ten
seconds, and a changed one at once.

If the file is damaged for good:

- `pin_retries.local.gpg` (pass) has only the counters. Stop Passless, remove it and start Passless.
- The other files have the PIN. Restore the file from a backup. For `pass` in Git, that is an earlier
  commit: `pass git log -- fido2/pin_state.gpg`, then
  `pass git checkout <commit> -- fido2/pin_state.gpg` and `pass git commit`.
- Without a backup, [remove the PIN](#forgotten-or-blocked-pin).

## Where it is stored

Passless stores a hash of the PIN, and counters for the attempts.

| Backend | Default folder | File | In Git |
|---------|----------------|------|--------|
| `pass` | `~/.password-store/fido2/` | `pin_state.gpg`: the PIN | Yes, if the store is |
| | | `pin_retries.local.gpg`: the counters of this computer | No |
| `local` | `~/.local/share/passless/local/` | `pin_state.json`: both | No |
| `tpm` | `~/.local/share/passless/tpm/` | `pin_state.json.tpm` or `pin_state.json.tpm.portable`: both | No |

Each computer counts its own attempts, also when they share a store.

## Options

```toml
[pin]
max_retries = 8           # attempts until the PIN is blocked
auto_lock_timeout = 0     # seconds until a blocked PIN has all attempts again, 0: never
enforcement = "optional"  # "never", "optional" or "required"
```

`max_uv_retries` is about notifications, not about the PIN: see
[Built-in UV stopped working](PERMISSIONS.md#built-in-uv-stopped-working-retry-exhaustion).
