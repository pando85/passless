# The `pass` backend

Passless keeps passkeys in your [password store](https://www.passwordstore.org/), one GPG-encrypted file for each,
under `fido2/` (`pass.path`). It needs an initialized store and a GPG key: see [permissions](PERMISSIONS.md#pass-backend).

## Git synchronization

If the store is a Git repository, Passless pulls changes and commits its own. With a remote it also pushes them.
To keep pulls and local commits but **turn off the automatic push**:

```toml
[pass]
git_sync = true
git_auto_push = false   # default: true
```

You can also use `--pass-git-auto-push=false` or `PASSLESS_PASS_GIT_AUTO_PUSH=false`. Publish your commits
yourself with `git -C ~/.password-store push`. `git_sync = false` turns off the automatic pull and commit as well.

**Agent profiles have their own Git settings.** An `isolated` agent with a `pass` backend uses `git_sync` and
`git_auto_push` of `[agents.profiles.<id>.storage.pass]`. Both default to `true`, whatever `[pass]` says:

```toml
[pass]
git_auto_push = false  # your own store only

[agents.profiles.release-bot.storage.pass]
store_path = "/home/user/.password-store-agents"
path = "fido2"
pin_path = "pin"
git_auto_push = true  # this isolated agent still pushes
```

A `same-user` agent shares your store and follows `[pass]`. See
[agent storage](agents/configuration.md#same-user-and-isolated-storage).
A Git push publishes all reachable commits, so use **separate Git repositories** for your store and the
agents' stores if one must not publish the other's changes.

## Externally managed password stores

If you use [pass-tomb](https://github.com/roddhjav/pass-tomb) or
[pass-coffin](https://github.com/ayushnix/pass-coffin), configure the availability
policy explicitly. For pass-tomb:

```toml
[pass]
availability = "tomb"
```

For pass-coffin, use `availability = "coffin"` instead. Set `store_path` to the
same password-store directory used by the extension if you do not use the default
`~/.password-store`. You can also use `--pass-availability=tomb` or
`PASSLESS_PASS_AVAILABILITY=coffin`.

### Policies

- `standard` (default): no availability filesystem probes. Passless offers to
  initialize a missing store only at startup, never while running.
- `tomb`: the configured store root must be an exact Tomb device-mapper mount
  point visible in the daemon's Linux mount namespace. Ordinary bind mounts and
  unrelated encrypted volumes are not mistaken for an open tomb.
- `mounted`: generic exact-mount-point availability for other managed
  filesystems, without requiring the Tomb device name. Both policies detect
  mount identity changes and do not require a Git repository.
- `coffin`: the extension's `.coffin` directory is treated as unavailable
  throughout opening and closing; `.coffin/coffin.tar.gpg` indicates a closed
  vault. This is compatible with the standard pass-coffin 1.2.x layout.

### Behavior

Initialize the underlying password store using the extension and `pass init`
before using managed mode. Passless never initializes or unlocks a managed
vault itself. It stays running when the store is closed, refuses credential
and PIN access while unavailable, and rebuilds the credential index when the
vault becomes available. The existing cache lifetime and path-based indexing
are unchanged. The daemon's normal maintenance loop also evicts locked state
when idle.

The lock check is local (no extension subprocesses, network requests or new
polling threads). The standard mode still uses its existing refresh and Git
behavior. Managed mode is currently supported for the main `[pass]` backend
(including same-user agents); independent isolated agent stores retain their
existing behavior.

When an operation is refused because the store is closed, Passless shows one desktop
notification and logs the reason. It notifies again only after the store has been used
successfully.

### Limitations

The daemon must see the same mounts as `pass open` / `pass close`. A service
mount namespace or an over-restrictive systemd sandbox can prevent that.
Opening a vault does not require restarting Passless. External extensions
do not coordinate their filesystem transitions with running authenticator
operations, so wait for an in-flight operation to finish before closing the
store. An already authenticated browser session is not revoked by locking
the vault. If closing interrupted a Git commit, check the working tree after
reopening before synchronizing.
