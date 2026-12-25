# Release workflow

```bash
.ci/release.sh
```

## Several pods

Before a release that changes `raa-gateway`, the stores, the RAA image or its chart, run the gate for
[several pods](docs/raa/high-availability.md). It takes about 70 minutes and about 6 GB of memory, and needs what
[lib.sh](charts/passless-raa/tests/lib.sh) needs. Build the images first, with the version of the release:

```bash
docker build -f contrib/raa/Dockerfile -t passless-raa:smoke .
docker build -f contrib/raa/smoke/rp.Dockerfile -t passless-raa-smoke-rp:smoke .
docker build -f contrib/raa/smoke/pc.Dockerfile -t passless-raa-smoke-pc:smoke .
make chart-ha-gate
```

Each part has a kind cluster of its own and runs alone too: `charts/passless-raa/tests/ha-gate.sh owner`.

| Part | What happens while agents work | When |
| --- | --- | --- |
| `sharing` | One passkey is used in two pods at once. A passkey sent to one pod by the sync is used on both, and deleted at the other. Changed session IDs, other users and strangers on port 8443 are refused | Each pull request (`make chart-e2e`) |
| `sync` | A user's own passless sends to one pod and deletes at the other. An answer gets lost, a sending arrives after its deletion, and all pods are replaced while the user changes passkeys | Before a release |
| `revisions` | Clients with a session and clients of MCP 2026-07-28, which have none, work side by side; other users' browsers are refused; all pods are replaced | Before a release |
| `proxy` | The same through an MCP gateway, agentgateway | Before a release |
| `dns` | Every 50th DNS question of a pod is lost, with the cluster's DNS settings and with those of the chart | Before a release |
| `owner` | The node with a user's sessions is cut off, and comes back; the pod with a session is killed | Before a release |
| `bystander` | A node without sessions is switched off | Before a release |
| `builds` | All pods are replaced twice within one drain, from `RAA_IMAGE` to `RAA_NEXT_IMAGE`; a user comes and goes | Before a release |
| `release` | One pod of the last release becomes several | Before a release |
| `network` | The network policy lets new pods through too late | Before a release |
| `outages` | Vault is sealed, then the identity provider is gone, a minute each, and the pods are replaced meanwhile | Before a release |
| `keys` | The encryption key, and then the CA of the pods, are replaced. A passkey that needs the removed key keeps nobody from their other one | Before a release |
| `space` | A page stores as much as it can in one user's browser, at seven sites at once | Before a release |

- **Test the update that users make.** `release` starts from one pod without `peers`: set `RAA_RELEASE` to the last
  release. `builds` uses the same image twice, and warns of it, unless you name two. Once a release has `peers`, repeat it
  from that release to this one. It starts with the chart of that release:

  ```bash
  # Built again under the same name: kind cannot load an image as it was pulled from a registry.
  echo FROM ghcr.io/pando85/passless-raa:X.Y.Z | docker build --pull --provenance=false -t ghcr.io/pando85/passless-raa:X.Y.Z -
  RAA_IMAGE=ghcr.io/pando85/passless-raa:X.Y.Z RAA_NEXT_IMAGE=passless-raa:smoke \
    charts/passless-raa/tests/ha-gate.sh builds
  ```
- If the lines with `TIME` differ much from
  [the measured times](docs/raa/high-availability.md#measured-times), find out why, or correct them there.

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
