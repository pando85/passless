# Encrypted local stores

The `local` backend writes plaintext files unless you give Passless a 32-byte key.

In a container, pass it as `PASSLESS_ENCRYPTION_KEY`, in base64 or hexadecimal, from a secret:

```sh
openssl rand -base64 32
```

On a desktop, keep it in a file:

```sh
openssl rand -out ~/.config/passless/store.key 32
chmod 600 ~/.config/passless/store.key
```

```toml
[security]
encryption_key_file = "/home/me/.config/passless/store.key"
```

The variable wins over the file. The key covers the daemon's `local` store,
every agent profile's `storage.local`, and their PIN state. `pass` and `tpm` have their own encryption
and ignore it. [Vault stores](raa/vault.md) require it.

**Back up the key apart from the store. Without it the passkeys are lost.**

## Existing stores and key rotation

Stop Passless, then:

```sh
passless crypto encrypt-store --dry-run
passless crypto encrypt-store
```

It encrypts the configured stores in place, one file at a time, and can be run again after an
interruption. To rotate, set `PASSLESS_ENCRYPTION_PREVIOUS_KEY` (or `encryption_previous_key_file`) to the old
key and the current setting to the new one, run it again, and remove the old key.

A passkey whose file is damaged cannot be used, and Passless says so instead of "no passkey". Your other passkeys
work, also those for the same site. To register again there, first delete the damaged one: the
[notification](NOTIFICATIONS.md#a-passkey-that-cannot-be-opened) has the command.

With a key set, Passless refuses to start on a store with plaintext files or with files of another key, or if
`PASSLESS_ENCRYPTION_KEY` is set but blank. `encrypt-store` lists the files it cannot verify, such as damaged
ones, and leaves them as they are: restore them from a backup or move them out of the store.

## What it protects

Each file is encrypted with AES-256-GCM under its own key, derived with HKDF-SHA256 from the master key
and a random salt. The file is bound to its store, site and credential ID: copied elsewhere, it does not
open. A profile's store is bound to the profile's name, so renaming a profile makes its store unreadable.

It protects copies of the store: disks, volumes, snapshots and backups that do not include the key. It
does not:

- hide which sites have a passkey (directory and file names);
- stop someone who can write to the store from deleting a file or restoring an older one;
- protect from whoever can read the key or the memory of the running daemon. Passless erases the
  variable from its own environment at startup, so programs it starts do not inherit it.

Decryption takes microseconds, so `local` stores keep no decrypted credential in memory between
operations.
