<h1 align="center">
  <img src="https://raw.githubusercontent.com/pando85/passless/master/assets/logo.svg" alt="Passless logo" width="160">
  <br>Passless
</h1>

<p align="center">
  <a href="https://github.com/pando85/passless/actions/workflows/rust.yml"><img src="https://img.shields.io/github/actions/workflow/status/pando85/passless/rust.yml?branch=master" alt="Build status"></a>
  <a href="https://github.com/pando85/passless/releases/latest"><img src="https://img.shields.io/github/v/release/pando85/passless" alt="Latest release"></a>
  <a href="https://crates.io/crates/passless-rs"><img src="https://img.shields.io/crates/v/passless-rs" alt="crates.io version"></a>
  <a href="https://aur.archlinux.org/packages/passless-bin"><img src="https://img.shields.io/aur/version/passless-bin" alt="AUR version"></a>
  <a href="https://github.com/pando85/passless/blob/master/LICENSE"><img src="https://img.shields.io/github/license/pando85/passless" alt="License"></a>
</p>

**Use passkeys on Linux without a hardware key, and let your AI agents sign in too: through MCP, on your computer or on
a server. You decide which sites they can access, and they never see your keys.**

- **Nothing to buy.** To your browser, Passless looks like a USB security key.
- **Your passkeys stay yours.** They are in your own password store, in the TPM chip of your computer or in encrypted
  files. There is no account to create.
- **Your agents can sign in for you.** For each site you choose: allow, ask me first, or deny.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/pando85/passless/master/assets/how-it-works-dark.svg">
    <img src="https://raw.githubusercontent.com/pando85/passless/master/assets/how-it-works-light.svg" alt="You use your own browser and confirm each sign-in with a click or your PIN. An AI agent uses a browser that Passless starts, and your rule for the site decides: allow, ask first or deny. Passless keeps the passkeys in pass, a TPM or encrypted files." width="860">
  </picture>
</p>

**Before you start:** a software key is [less isolated](#security) than a hardware key. Everything for agents is
**experimental** and not yet validated for production use.

## What you get

**For you**

- Sign in with passkeys in Firefox, Chromium and other browsers. [SSH keys](docs/CLIENT_COMPATIBILITY.md#openssh-security-keys--sk) work too.
- Confirm with a click on a desktop notification, or with a [PIN](docs/PIN.md).
- Have the same passkeys on several computers and on your [Android phone](#android), through your own Git repository.
- List, rename and delete passkeys with `passless client`, also those on hardware keys.
- Make encrypted [backups](docs/CREDENTIAL_BACKUP.md), and [check your store](docs/security/crypto-audit.md) for weak points.

<p align="center">
  <img src="https://raw.githubusercontent.com/pando85/passless/master/assets/sign-in.png" alt="A browser on webauthn.io asks for a security key, and a desktop notification from Passless offers Accept and Deny" width="640">
  <br><em>Signing in on a test site: the browser asks for the security key, and Passless asks you.</em>
</p>

**For your AI agents** (experimental)

- They sign in with [your passkeys](docs/agents/same-user.md), or with [passkeys of their own](docs/agents/isolated.md).
- They work on your computer, or [on a server](docs/raa/README.md) for one or several people.
- You set [rules for each site](docs/agents/rules.md), and read in the [audit log](docs/agents/audit.md) what they signed in to.

## Quick start

### Install

**Arch Linux**, from the AUR: `passless-bin` is the release binary, `passless` builds from source.

```bash
yay -S tpm2-tss passless-bin
```

**Other distributions**, with the binary for `x86_64` (there is one for `aarch64` too). It needs the libraries of
`tpm2-tss` and `libudev`. On Debian 13: `libtss2-esys-3.0.2-0t64 libtss2-tctildr0t64 libtss2-mu-4.0.1-0t64 libudev1`.

```bash
version=0.38.0   # the latest release
git clone --depth 1 --branch "v$version" https://github.com/pando85/passless.git && cd passless
file=passless-$version-x86_64-unknown-linux-gnu.tar.gz
curl -fLO "https://github.com/pando85/passless/releases/download/v$version/$file" -fLO "https://github.com/pando85/passless/releases/download/v$version/$file.sha256"
sha256sum -c "$file.sha256" && sudo tar -xzf "$file" --no-same-owner -C /usr/local/bin
make install-sysusers install-udev install-modules install-systemd
```

**From source**, with [these dependencies](DEVELOPMENT.md#prerequisites): run `make install` in a clone. This build has
no TPM backend.

### First-run setup

```bash
sudo usermod -aG fido "$USER"   # lets your user create the virtual key
sudo modprobe uhid              # needed only now, later it is loaded at boot
```

**Log out and in again**, so that the new group counts. Then start Passless as your own user, without `sudo`. It keeps
passkeys in `pass` by default, so create a password store first if you have none:

```bash
pass init <your-gpg-key-id>     # only without a store. gpg --full-generate-key makes a key
systemctl --user enable --now passless.service
passless client info            # shows the virtual key
```

Something wrong? See [permissions and troubleshooting](docs/PERMISSIONS.md#troubleshooting).

### First sign-in

1. Open [webauthn.io](https://webauthn.io), a public test site. Browsers from Flatpak or Snap, and some Electron apps,
   [may not reach the key](docs/CLIENT_COMPATIBILITY.md#flatpak-and-snap-packages).
2. Type any name and choose **Register**. If the browser asks where to save the passkey, choose the security key.
3. Accept the notification from Passless. Then choose **Authenticate** and accept again. You are signed in.

### Settings

Settings are in `~/.config/passless/config.toml`. `passless config print` shows all of them with their defaults: save the
output as that file and edit it. `passless config check` finds mistakes. Restart the service afterwards. Command-line
options win over the file.

## Where your passkeys are kept

| Storage | What it does | State |
| --- | --- | --- |
| [`pass`](docs/PASS_AVAILABILITY.md) | GPG-encrypted files, synced with Git if you want. Works with pass-tomb and pass-coffin | Stable, the default |
| [`local`](docs/ENCRYPTED_LOCAL_STORE.md) | Files in a folder, encrypted with a key that you create | **Set the key.** Without it the files are plain text, for testing only |
| `tpm` | Files sealed by the TPM of this computer. The keys can also be made in the TPM: [portable](docs/TPM_PORTABLE.md) to other computers with a recovery seed, or [device-bound](docs/TPM_DEVICE_BOUND.md), without any backup | Experimental |

How this compares:

| | Hardware security key | Password manager that syncs | Passless with `pass` |
| --- | --- | --- | --- |
| Where the private key is | On the device. It [can't be copied](https://www.yubico.com/resources/glossary/what-is-a-passkey/) | With the provider, which [can sync it](https://passkeys.dev/docs/reference/terms/) to your devices | In your GPG-encrypted store |
| A second computer | Plug the key in | Through the provider | Through your own Git remote |
| If you lose it | Use a second key that you registered before | The provider can restore it | Clone the store. You need your GPG key |

## AI agents

> [!WARNING]
> Agent mode and remote agent access are **experimental and not yet validated for production use**. Settings and
> behavior may change without notice.

There are three ways to use it:

| | Whose passkeys | Good for |
| --- | --- | --- |
| On your computer, [`same-user`](docs/agents/same-user.md) | Yours. The agent signs in as you | An assistant that works for you |
| On your computer, [`isolated`](docs/agents/isolated.md) | Its own. Passless gives it no access to yours | Automation with an account of its own |
| On a server, [remote agent access](docs/raa/README.md) | Those in the server's store | Agents on other machines, several users |

In all of them, Passless starts a browser, and your agent drives it with the tools of
[Playwright MCP or chrome-devtools-mcp](docs/agents/browser-tools.md). When a site asks for a passkey, Passless checks
your rule, signs in and writes the audit log. This is a rule in `~/.config/passless/config.toml`:

```toml
[[agents.profiles.coding.rules]]
rp_id = "github.com"       # this site only
authenticate = "request"   # sign in: "allow", "request" (ask me first) or "deny"
register = "deny"          # create a passkey: the same three
```

One command adds the MCP server to Claude Code. Without `--yes` it only shows the change:

```bash
passless agent mcp install --client claude-code --user --profile coding --yes
```

The [agent quick start](docs/agents/quick-start.md) has the whole setup, also for opencode, Cursor and VS Code.

- **Sites:** a site without a rule is refused. A rule for all sites (`*`) needs an extra setting.
- **Asking:** you get a notification. **Allow always** is remembered for that site until you
  [revoke it](docs/agents/rules.md#granted-rules). For a new passkey you can be asked each time.
- **Accounts:** you can limit an agent to [some of your passkeys](docs/agents/same-user.md#credential-scope).
- **Limits:** a session has a maximum time (`max_session_ttl`) and a maximum number of sign-ins (`max_operations`).
- **Results for the agent, off by default:** with `--with-site-tools`, `passless_list_sites` tells the agent
  [where it may sign in](docs/agents/browser-tools.md#where-the-agent-may-sign-in), and `passless_sign_in` opens a site and
  says [what became of the sign-in](docs/agents/browser-tools.md#signing-in-with-a-result). On a server both are on.
- **Extra tools with Playwright MCP, off by default:** `passless_request_access` asks you
  [before the agent opens a site](docs/agents/browser-tools.md#asking-before-navigating), `passless_list_accounts` shows which
  accounts it may choose, and `passless_scrape` [reads signed-in pages](docs/agents/browser-tools.md#reading-signed-in-pages) through Firecrawl.

Rules decide where an agent signs in, **not what it does afterwards**. An agent that runs as your own Linux user
could also read your files or answer the notification itself: [give it a user of its own](docs/agents/containment.md#same-user-and-different-user)
if that matters. Read the [security model](docs/agents/security.md) first. If a site offers scoped tokens or service
accounts, [prefer them](docs/agents/README.md#prefer-these-where-available).

**On a server**, remote agent access (RAA) runs as a container, with a [Helm chart](charts/passless-raa/README.md) or
[Docker Compose](docs/raa/deploy.md). Agents connect with a token, or users log in through your
[identity provider](docs/raa/oidc.md). Passkeys can be in [HashiCorp Vault](docs/raa/vault.md), and your computer can
[send copies](docs/raa/sync.md) of those you choose. A server can't
ask you, so its rules only allow or deny. Write them first: without any, the Helm chart lets agents sign in at every site
that has a passkey. How it works: [architecture](docs/raa/architecture.md).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/pando85/passless/master/assets/remote-agents-dark.svg">
    <img src="https://raw.githubusercontent.com/pando85/passless/master/assets/remote-agents-light.svg" alt="AI agents connect over MCP, through an MCP gateway or an HTTPS proxy, to one container. Its gateway checks who is calling and gives each session a new browser. When a site asks for a passkey, the rules allow or deny it. Optional: an identity provider, passkeys in Vault, and copies of the passkeys from your computer." width="860">
  </picture>
</p>

## Android

[Password Store (Passkey Edition)](https://github.com/pando85/Android-Password-Store) uses the same `pass` store and
the same passkey format. A passkey made on one side works on the other, and Git carries it. The app is a provider for
Android's Credential Manager, so browsers and apps that support this can use your passkeys. Get it from
[F-Droid](https://f-droid.org/packages/app.passwordstore.pando85/) or
[GitHub](https://github.com/pando85/Android-Password-Store/releases).

## Security

**Passless does not isolate your keys as a hardware security key does.** Your passkeys are encrypted (with `pass`, a TPM or
a key that you set), and Passless turns off core dumps and tries to keep secrets out of swap. But somebody who takes over
your computer can get at software keys more easily than at keys in secure hardware. For many people that is fine, as the
key is always at hand and fits into Linux. For accounts of high value, or a stricter threat model, use a hardware key.

Passless runs as a normal user and needs only `/dev/uhid`, not root. See
[permissions and hardening](docs/PERMISSIONS.md).

## Documentation

- **Daily use:** [PIN](docs/PIN.md), [notifications](docs/NOTIFICATIONS.md), [browsers and apps](docs/CLIENT_COMPATIBILITY.md), [backup](docs/CREDENTIAL_BACKUP.md), [permissions](docs/PERMISSIONS.md)
- **Storage:** [`pass` and Git](docs/PASS_AVAILABILITY.md), [encrypted files](docs/ENCRYPTED_LOCAL_STORE.md), [portable TPM](docs/TPM_PORTABLE.md), [device-bound TPM](docs/TPM_DEVICE_BOUND.md)
- **Details:** [SSH and protection levels](docs/CRED_PROTECT.md), [signature counter](docs/SIGNATURE_COUNTER.md), [machines without a desktop](docs/NOTIFICATIONS.md#without-a-desktop-automatic-approval)
- **Agents:** [overview](docs/agents/README.md), [quick start](docs/agents/quick-start.md), [rules](docs/agents/rules.md), [remote access](docs/raa/README.md)
- **Changes:** [changelog](CHANGELOG.md)

## Contributing and license

Bug reports and ideas are welcome in the [issues](https://github.com/pando85/passless/issues), questions in the
[discussions](https://github.com/pando85/passless/discussions). [DEVELOPMENT.md](DEVELOPMENT.md) explains how to build
and test. Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).

Passless is a FIDO2/WebAuthn authenticator written in Rust, on top of [soft-fido2](https://github.com/pando85/soft-fido2).
The license is [GPL-3.0](LICENSE).

## Acknowledgements

A big thank you to [PassKeeZ](https://github.com/Zig-Sec/PassKeeZ), a FIDO2 authenticator for Linux. It gave this
project motivation and direction.
