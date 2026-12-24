# Release workflow

```bash
.ci/release.sh
```

## Upgrade dependencies

Requirements:

- `cargo-edit`: `cargo install cargo-edit`

Upgrade dependencies:

- `cargo upgrade` or `cargo upgrade --incompatible`

Update cargo lock dependencies:

- `cargo update`

## When publishing fails

The tag starts the `Rust` workflow. Its jobs for the GitHub release, the crates and the image with its chart do not
wait for each other. `aur-publish` starts when the whole run is green.

- Something failed: use "Re-run failed jobs" on the run of the tag. Crates that crates.io already has at this version are
  skipped, and the AUR packages follow once the run is green.
- Crates by hand: `git checkout vX.Y.Z`, then `make publish` with `CARGO_REGISTRY_TOKEN` set.
- AUR by hand, from the same checkout: import the signing key with `gpg --import .ci/keys/pgp/*.asc`, then
  `PROJECT_VERSION=X.Y.Z .ci/generate-pkgbuild.rh PKGBUILD-bin` (needs
  [rash](https://github.com/rash-sh/rash)). Copy the result as `PKGBUILD`, with `.ci/passless.install`, to a clone of
  `ssh://aur@aur.archlinux.org/passless-bin.git`, run `makepkg --verifysource` and `makepkg --printsrcinfo > .SRCINFO`,
  commit and push. The same for `passless` with `PKGBUILD`, and `.ci/keys` copied as `keys`.

Don't re-run an old `aur-publish` run: it uses the workflow file of its time, and the AUR packages could go back to an
older release.
