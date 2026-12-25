# Sending your passkeys to RAA

With [remote agent access](README.md), agents sign in with the passkeys that are in the server's store. This page is about
getting yours there. passless on your computer sends the passkeys of the sites you choose, and keeps them up to date: a new
passkey, a new name, a deletion.

> **EXPERIMENTAL**, like all of [RAA](README.md): not yet validated for production use. Start with a passkey that you can lose.

- **One way.** Your computer sends. The server never returns a passkey, and changes nothing on your computer.
- **Only the sites you list.** The others stay where they are.
- **Your own sign-ins never wait for it.** If the server or your login is gone, changes are kept and sent later.

In the diagram, follow the passkey from top to bottom. Every arrow of it points away from your computer:

```mermaid
flowchart TB
    subgraph pc["Your computer"]
        store[("Your store: pass or local")] -->|"passkeys of the sites on your list"| passless["passless"]
    end
    passless -->|"sealed for the daemon"| gw
    subgraph server["Server"]
        gw["Proxy and raa-gateway"] -->|"still sealed"| daemon["passless daemon"]
        daemon -->|"encrypted again"| copies[("Your folder in Vault, or your store there")]
    end
    copies -.->|"sign-ins only, never the passkey"| agent["Your agents"]
```

A copy at the server is a copy that agents can use, and that whoever takes over the server can steal.
Read [what a compromised server means](#what-a-compromised-server-means) before you send any.

This page is for the user. The operator of the server [sets it up there](sync-server.md) first.

- [What you need](#what-you-need) and [set up your computer](#set-up-your-computer)
- [What is sent, and when](#what-is-sent-and-when)
- [What is encrypted where](#what-is-encrypted-where)
- [Configuration](#configuration) and [commands](#commands)
- [Status and troubleshooting](#status-and-troubleshooting)
- [The signature counter](#the-signature-counter)

## What you need

- **On your computer:** passless 0.35.0 or later, with the `pass` or the `local` backend. Passkeys in a TPM cannot leave it, so
  they cannot be sent. If you build passless yourself, it needs the feature `sync`, as with `make install`.
- **From the operator:** the address of the server, and the issuer, client ID and scopes for the login. The server needs
  [the sync set up](sync-server.md), also with 0.35.0 or later, and with a store of your own there.
- **Ask the operator too: at which sites may my agents sign in?** If your profile has no rules, a server from the Helm chart
  lets agents sign in at every site whose passkey you send.
- **The right time on both,** with NTP. The [signature counter](#the-signature-counter) depends on it.

If you are the only user, you may not need this: with the `pass` backend on both sides,
[git already carries the passkeys](deploy.md#your-password-store-pass-backend) in both directions.

## Set up your computer

In `~/.config/passless/config.toml`, with what the operator gave you:

```toml
[sync]
server = "https://raa.example.com"
sites = ["github.com", "example.org"]
issuer = "https://idp.example/oauth2/openid/passless-sync"
client_id = "passless-sync"
# scopes = ["passless_sync", "offline_access"]   # if the operator says so
```

Check the file before you restart: with a mistake in it, passless does not start, and you cannot sign in anywhere. Then log in, and
look at the result:

```bash
passless config check && systemctl --user restart passless
passless sync login
passless sync status
```

After the login, passless asks three questions, and sends nothing before you say yes to all:

1. **Is this your account?** Your browser may have been logged in as somebody else. passless shows your name if the provider tells it,
   and otherwise the server's name for your store.
2. **Send these passkeys?** It shows the server, its key, the sites, and how many passkeys they have.
3. **Send passkeys to this server?** This one comes [as a message on your desktop](#the-question-on-the-desktop): choose **Accept**.

## What is sent, and when

| You do this | What happens at the server |
| --- | --- |
| Register a passkey at a listed site | The passkey is added, a few seconds later |
| Rename it, or change its [protection level](../CRED_PROTECT.md) | The copy is changed |
| Sign in | Nothing is sent |
| Add a site to the list | Its passkeys are sent, after a restart of passless and [your yes](#the-question-on-the-desktop) |
| Register a passkey at a site that is not listed | Nothing |
| Delete a passkey, or take a site off the list | [What is deleted when](#a-deletion) |

passless also compares your store with the server: 30 seconds after it starts, every 6 hours, after a login, and when you ask
for it. So it finds what changed in other ways, such as a `git pull`.

### The first login

You allow the sync once, in your browser. Look at the three questions near the end: nothing is sent before you say yes.

```mermaid
sequenceDiagram
    participant U as You
    participant P as Your passless
    participant I as Identity provider
    participant G as Server

    U->>P: passless sync login
    P->>U: opens the login page in your browser
    U->>I: log in
    I-->>P: code, to a local address
    P->>I: code for tokens
    I-->>P: access token, refresh token
    P->>G: GET /sync/v1/info
    G-->>P: name of your store, the server's public key
    P->>U: is this your account?
    U->>P: yes
    P->>U: server, key, sites, number of passkeys: send them?
    U->>P: yes
    P->>P: remember the server and its key
    P->>U: message on the desktop: send passkeys to this server?
    U->>P: Accept
    loop each passkey of a listed site
        P->>P: seal it for the server's key
        P->>G: PUT /sync/v1/passkeys/ID
        G-->>P: created
    end
```

The key is remembered from this first contact. To be sure that nobody is in between, compare the fingerprint that you see
with the one that the server's operator gets from `passless agent-admin --output plain sync key`.

### The question on the desktop

passless asks on the desktop before passkeys go where they did not go before: to another server, to another key of the server, or
those of more sites. A site that you take off `exclude` counts as one more, and so does a site of your login provider that `*` left out before. The
message marks what is new.

```mermaid
flowchart TD
    A[passless starts, or you log in] --> B{Another server, another key<br/>or more sites than you accepted?}
    B -->|no| S[It sends]
    B -->|yes| Q[Message on the desktop]
    Q -->|Accept| S
    Q -->|Deny, or you close it| W[It sends nothing. The rest of passless works as usual]
    W -->|next start, or passless sync now| Q
```

- **While it waits,** nothing is sent and nothing is deleted at the server, also not for the sites that you accepted before. passless
  remembers what you change, and does it after your yes. `passless sync status` says "waiting for your yes".
- **New passkeys** of a listed site, renames and deletions need no question.
- **You changed nothing yourself?** Choose **Deny** or close the message, and look at `[sync]` in your configuration.
- **Without a desktop,** for example over SSH, passless tries every minute to show the message, and sends nothing. On a machine that
  never has one, start passless with
  [`PASSLESS_INTERACTION_MODE=automatic`](../NOTIFICATIONS.md#without-a-desktop-automatic-approval): it then sends without this
  question, and answers its other questions by itself too.

**The log tells where your passkeys go,** at each start, after each login and after each yes:

```bash
journalctl --user -u passless | grep "sends passkeys of"
```

### A change

Look at the first two steps: your registration is finished before anything is sent. What the server does with the passkey is in the
[architecture](architecture.md#passkeys-that-users-send).

```mermaid
sequenceDiagram
    participant U as You
    participant P as Your passless
    participant G as Server

    U->>P: register a passkey
    P-->>U: done, you are signed up at the site
    P->>P: write down the change, wait 2 seconds
    P->>P: read the passkey, seal it
    P->>G: PUT, with your login
    G-->>P: created
```

Agents can use the passkey within a minute, if a [rule](../agents/rules.md) of their profile allows its site. The sync opens
the user's store in Vault only for its own request. It does not unlock it for agents.

A passkey that the server already has is only replaced by itself: the same key, site and user. Another one with the same ID
is refused.

**With `pass`,** reading a passkey needs your GPG key. passless never asks for its passphrase by itself. A passkey that it
cannot read waits until you use your key the next time, or run `passless sync now`.

**With a GPG key on a smartcard,** passless does not ask the card by itself either, since each passkey may need a touch. A new
passkey is sent when you register it. An older one is sent when you next sign in with it, or together with all others by
`passless sync now`, which tells you when to touch the card.

### A deletion

A deletion cannot be taken back at the server, so passless wants to be sure that it was you. Look at the two cases: a passkey
deleted through passless, and a file that is just missing.

```mermaid
sequenceDiagram
    participant U as You
    participant P as Your passless
    participant G as Server

    alt you delete it through passless
        U->>P: delete the passkey
        P->>G: DELETE
        G-->>P: deleted
    else its file is missing
        P->>P: comparison: gone here, still at the server
        P->>P: look again after 10 seconds
        P->>U: notification: a deletion needs your confirmation
        U->>P: passless sync now --confirm
        P->>G: DELETE
        G-->>P: deleted
    end
```

**What is deleted when:**

| What happens | The copy at the server |
| --- | --- |
| You delete the passkey through passless | Deleted. Without network or login: as soon as both are back |
| You delete it while an earlier sending has no answer yet, for example after a lost connection | Deleted, and once more 90 seconds after the sending, as that can still arrive after the first deletion. A `passless sync now` or a logout waits for it |
| You take its site off the list | Deleted after the restart. If that is more than half of your copies, only after you confirm it |
| Its file is missing | Kept, until you confirm |
| You delete a passkey that cannot be opened, for example because its file is damaged | Kept, until you confirm: it may be the last good one |
| You deleted it, and later it is back at the server, for example from a backup | Kept, until you confirm. passless remembers your last 512 deletions, for 180 days |
| You turn your computer off, lose it, or remove `[sync]` | Kept |
| `passless sync logout` | Kept. Deleted with `--delete-copies` |
| The operator blocks your account | Kept |
| Your agent registered the passkey at the server, or somebody imported it there | Kept, in any case: the sync deletes only what came through it |

passless also stops and asks when something looks wrong as a whole:

- More than half of the copies are missing at the server. It may be the wrong server, or one that lost its data. Go on with
  `passless sync resend --all` to send them again, or with `sync now --confirm` if they were deleted on purpose. If you sync
  only one passkey, a single deletion from another computer is already more than half.
- A shorter list of sites would delete more than half of the copies. `sync now --confirm` agrees to it.

Deleting a passkey, here or there, does not remove it from your account at the site. Do that at the site.

### A lost login

A login lasts from hours to months, depending on the [identity provider](sync-server.md#1-the-identity-provider). Look at what goes
on meanwhile: you sign in as always, and agents keep working with the copies that they have.

```mermaid
sequenceDiagram
    participant U as You
    participant P as Your passless
    participant I as Identity provider
    participant G as Server

    P->>I: new access token, please
    I-->>P: no, the login has ended
    P->>U: one notification, and the login page opens once
    Note over U,P: you go on using your passkeys, changes are written down
    U->>I: log in, now or later
    I-->>P: new tokens
    P->>G: same store as before?
    G-->>P: yes
    P->>G: everything that has changed since
```

- The page opens by itself once for each lost login, at most every 12 hours, and only when you are at your desktop.
  `open_login_page = false` leaves only the notification, and so does a desktop without systemd: run `passless sync login` then.
  The notification goes away by itself when the login is back.
- An unreachable server or provider is no lost login, and opens no page. passless tries again, first after 5 seconds and at
  last every 15 minutes, and tells you if it lasts longer than a day.
- **Deletions wait too.** Until you log in, agents can still use a passkey that you have deleted on your computer. passless
  reminds you once a day. If it is urgent, remove the passkey at the site, or have the operator delete the copy.
- Logging in with another account sends nothing: passless compares the store with the first login.

### Several computers

Each computer has a login and a list of its own, and they all write to the same store of yours. Look at the deletion: the
second computer still has the passkey, but does not send it again.

```mermaid
sequenceDiagram
    participant A as Computer A
    participant G as Server
    participant B as Computer B

    A->>G: PUT passkey 1
    B->>G: PUT passkey 2
    Note over G: agents can use both
    B->>G: PUT passkey 1, B has it too
    G-->>B: unchanged
    A->>G: DELETE passkey 1
    B->>G: list of passkeys?
    G-->>B: only passkey 2
    Note over G,B: "gone": kept on B, not sent again
```

- **Send it again** with `passless sync resend <site>`, if the deletion was a mistake.
- **Keep the lists equal.** A site that is on the list of A but not of B is deleted by B only if B sent it, and A then shows its
  passkeys as `gone`.
- **Names and protection level:** the last change wins.
- With one `pass` store shared over git, one computer with sync is enough. What you delete on another one is
  then a missing file here, and needs your confirmation.

## What is encrypted where

Follow one passkey on its way. Only two places have it in the clear: your computer and the daemon at the server.

| Where | Protected by | Who can read it |
| --- | --- | --- |
| Your store | As before: GPG, or the [encrypted store](../ENCRYPTED_LOCAL_STORE.md) | You |
| On the way, up to the proxy | TLS, and sealed for the daemon's key | Nobody between |
| Proxy, the way behind it, raa-gateway | Sealed for the daemon's key. Behind the proxy also TLS, if the [operator turned it on](sync-server.md#4-the-route) | None of them needs to. But raa-gateway runs in the same container as the key |
| The daemon, for a moment | Not | The daemon |
| Vault, or the volume | AES-256-GCM with the server's `PASSLESS_ENCRYPTION_KEY` | The daemon |

Sealing uses HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) with P-256 and AES-256-GCM. The key pair comes from the
server's encryption key, so all containers with that key have the same one. A sealed passkey is bound to your store, its site and
its ID: it cannot be passed off as another one, or put into somebody else's store.

What is not hidden: the server and its operator see which sites you send.

**The files on your computer** are below `~/.local/state/passless/sync/`. They name the sites, and `token.json` holds your login in
plain text. No file there holds a passkey. Only your user can read them, which includes every program that you run:

- Leave the directory out of backups of your home directory.
- Give agents on this computer [a user of their own](../agents/isolated.md). One that runs as you can read the login, for example by
  opening the file in its browser, and can ask passless to send or delete.
- If the login got out, run `passless sync logout`. If you no longer have the computer, the login has to be
  [ended at the identity provider](sync-server.md#ending-a-login).

### What a compromised server means

**Whoever controls the RAA container has all the passkeys that were sent to it.** They get those in `local` stores at once, and
with Vault within hours those of everyone who syncs: each computer logs in at least every 6 hours, and its login opens the store.
Sealing does not help there, since the key is in the container. Ending the sync does not help either: a copy that was stolen stays
stolen.

A flaw in the browser is enough for it. All users of a server share the container and one user in it, so code that gets out of the
browser of **any** user's agent [can read the key and every `local` store](security.md#what-the-shared-user-exposes).

So send as few sites as your agents need. Afterwards, the only cure is at the sites: remove the passkeys there, and register
new ones.

| Somebody has | They can | They cannot |
| --- | --- | --- |
| Your sync token | See which sites have passkeys in your store there, add passkeys of their own accounts, delete the copies that came through the sync, and keep your own sync waiting | Read or replace a passkey, delete one that an agent registered, or use `/mcp` |
| Your sync token, and access to Vault | Also read the encrypted copies, and damage them | Decrypt them. The operator [limits who reaches Vault](sync-server.md#2-vault) |
| The proxy | Use your sync token until it expires. Hold back a deletion and tell you that it was done. Send a passkey once more, within 10 minutes | Open a sealed passkey, as long as the server's encryption key stays secret |
| A recording of the traffic behind the proxy, if that is plain HTTP, and later the server's encryption key, even a retired one | Open every passkey in it. Replace them at the sites | |
| The proxy, during your **first** login | Give you a false key, and read what you send | Do so if you compare the fingerprint |
| Control of an agent | What its rules allow | Reach the sync, which has no tool and needs another token |
| A program that runs as you on your computer | Read a store that is not encrypted. Change the configuration and the files of the sync, and so send your passkeys to a server of their own, **also without a question or a notification**. With a GPG key on a smartcard that needs a touch, get each passkey as you use it | Change what the system's journal already says, for example [where your passkeys went](#the-question-on-the-desktop), unless it can become root. It can add lines, and so many that old ones are deleted. It can also keep passless from writing there, so a missing line proves nothing |

**Against a program that runs as you,** it helps to run what you do not trust as another user, as for
[agents](../agents/isolated.md). A smartcard that needs a touch limits such a program to the passkeys that you use while it
runs. Disk encryption does not help: while you are logged in, your programs can read your files.

**Never send the passkey of your login provider.** An agent that can sign in there can get any token of yours. `sites = ["*"]`
leaves out the hosts of the issuer and of the login page, and the domains above them: with `idp.example.com`, also `example.com`. To
send such a passkey all the same, name its site in `sites`. Put these into `exclude` yourself: other addresses of the provider, a
site that you log in to it with (such as GitHub or Google), and Vault's own site, if it has passkeys.

## Configuration

| `[sync]` | Default | |
| --- | --- | --- |
| `server` | | URL of the server, `https://`. Required, like `issuer` and `client_id` |
| `sites` | | The sites whose passkeys are sent, as exact RP IDs in lower case. `["*"]` means all but the login provider's. `[]` sends nothing. Required |
| `exclude` | `[]` | Sites that are never sent, also with `*` |
| `issuer` | | The identity provider's issuer URL for the sync client |
| `client_id` | | The sync client |
| `scopes` | `["passless_sync"]` | What to ask the provider for. Add `offline_access` [where it is needed](sync-server.md#1-the-identity-provider) |
| `open_login_page` | `true` | Open the login page once when the login is lost |

There is no `[sync]` with the `tpm` backend, with `--agents-only`, or with a `signature_counter` other than `clock`.

## Commands

| Command | |
| --- | --- |
| `passless sync login` | Log in, also after a lost login or when the server's key has changed. `--no-browser` prints the address for a browser elsewhere, and takes the address that this one ends at |
| `passless sync status` | Login, server, difference of the clocks, sites, how many passkeys are in which state. `--output json` for scripts |
| `passless sync now` | Compare and send now. May ask for your GPG passphrase or a touch of your card. `--confirm` shows the deletions that wait, and asks |
| `passless sync resend <site>` | Send copies again that are gone at the server. `--all` for all sites |
| `passless sync logout` | End the sync on this computer. The copies stay at the server, unless you add `--delete-copies`. While that still deletes, a new login is refused; a plain `sync logout` stops it and keeps the rest. If the login ends before all copies are deleted, `sync login` offers to delete the others |

## Status and troubleshooting

`passless sync status` counts your passkeys by state:

| State | Meaning | What to do |
| --- | --- | --- |
| `sent` | The server has it | |
| `waiting` | Not sent yet: no network, no login, or the GPG key is locked or on a card | Nothing. Or `sync now` |
| `held` | The deletion of the copy needs your confirmation: the passkey is missing here, or you deleted it and it is back at the server | `sync now --confirm`, or put the file back |
| `deletion waiting` | You deleted it, and the server has not confirmed it yet. Agents can still use it | Nothing. If it stays, look at `Stopped:` and at the login |
| `gone` | It was sent, and somebody deleted the copy | Nothing, or `sync resend` |
| `withdrawn` | Its site is off the list, so the copy was deleted | |
| `refused` | It cannot be sent, or the server does not take it. The reason is behind it | See below |
| "at the server that are not known here" | Another computer sent it, or it was in your store there before | |
| "at the server that are not from the sync" | An agent registered it there, or somebody imported it. The sync never deletes it | To remove it, ask the operator |

If nothing at all is sent, the line `Stopped:` says why. passless also tells you once, in a notification.

**Without a `Stopped:` line,** but with passkeys that stay `waiting` and an old `Last answer:`, the server or the login provider cannot
be reached. passless goes on trying, and tells you after a day. Look at your network, at the address in `server`, and whether the login
provider's page opens in your browser.

| Reason or message | What to do |
| --- | --- |
| "not logged in", "the login has ended" | `passless sync login` |
| "waiting for your yes" | Answer [the question on the desktop](#the-question-on-the-desktop). `passless sync now` shows it again |
| "\[sync\] names another server or login provider", "another store for you than before" | `passless sync logout`, then `passless sync login`. Ask the operator first if you changed nothing |
| "the clock of this computer is …" | Set the wrong clock right. More than 10 minutes apart, the server refuses everything; passless tries again every 15 minutes |
| `sync login`: "`https://…` answered 401" | The server refuses your login. The operator has to look: [`unauthorized`](sync-server.md#what-the-refusals-mean) |
| `sync login`: "answered 502", "answered 503" | The server, its Vault or its proxy is down. Try again later, or ask the operator |
| `sync login`: "the login provider refused it: invalid_scope" | Compare `scopes` with what the operator gave you. You may also not be in the group that may sync: ask |
| `sync login`: "the login provider refused it", "the provider refuses it", with another reason | Compare `issuer` and `client_id` with what the operator gave you |
| "the login provider gave no refresh token" | The login is refused, as it would end within minutes. Add `offline_access` to `scopes`, if the operator says that [the provider needs it](sync-server.md#1-the-identity-provider) |
| "the login provider refuses `client_id` or its settings" | Compare `issuer`, `client_id` and `scopes` with what the operator gave you |
| "the server does not accept the login for this" | The operator has to compare the server's `[sync]` with the provider, and look at the rights in Vault: [`unauthorized`](sync-server.md#what-the-refusals-mean). passless tries again every 15 minutes |
| "the server is too old, or its sync is off" | Ask the operator. Tried again every 15 minutes |
| "does not have signature_counter = "clock"" | The operator has to [set it](sync-server.md#what-the-refusals-mean) |
| "the server's list of passkeys is damaged or too long" | Ask the operator |
| "Passkeys are not synced, and deletions do not reach the server" | The sync did not start. The message says why, for example that this store cannot send its passkeys |
| `deleted_in_vault` | Somebody deleted the copy's content in Vault, but not its entry. The operator has to remove the entry, or restore the content |
| `cannot_open` | The server cannot read what it has under this ID. The operator has to look, usually after a change of the encryption key |
| `different_key` | The server has another passkey under this ID, and does not replace it. Ask the operator |
| `too_many` | You have 512 passkeys at the server, which is the limit. Send fewer sites |
| `unknown_key`, "the server's key changed" | Ask the operator whether the server has a new encryption key. If so, `sync login` |
| "no running passless daemon with \[sync\]" | Start passless, or restart it after a change of its configuration. If it does not start: `passless config check` and `journalctl --user -u passless` say why |
| "\[sync\] requires a passless build with the `sync` feature" | passless does not start. Install a build that has it ([what you need](#what-you-need)), or take `[sync]` out |
| "The passkey store cannot be read, so nothing is compared" | Nothing is deleted at the server because of it. Is the directory of your store there, and may you read it? |
| `malformed` | This passkey cannot be sent: it is not discoverable, or its key belongs to a device. Nothing is wrong at the server. Register another one at the site |
| "the server refuses this account", or any other reason | The server is not set up for you, or not right. Give the operator the reason: [what it means](sync-server.md#what-the-refusals-mean). passless tries again every 6 hours, or with `sync now` |

- **The login page opens every day:** the provider ends the login early. The operator can
  [raise the limits](sync-server.md#1-the-identity-provider).
- **An agent cannot sign in with a passkey that is `sent`:** is there a [rule](../agents/rules.md) for its site? Do the clocks
  agree? A new copy can take a minute.
- **Going back to an older passless:** run `passless sync logout --delete-copies` before, as its
  [counter](#the-signature-counter) would fall behind that of the copies.

## The signature counter

Agents sign in with the copies, and your own passless does not know. So that sites accept both, both sides must take the time as the
[signature counter](../SIGNATURE_COUNTER.md#what-the-clock-changes): `signature_counter = "clock"`, the default. Strict sites then
refuse a computer whose clock is behind, and no site can see a cloned passkey by its counter any more.

The passkey's other data stays as it is. That includes the flag that tells sites whether a passkey is
[backed up](../CREDENTIAL_BACKUP.md#backup-eligibility-be--bs). Most passkeys of passless say "single device". They are sent too,
and go on saying so, although there is now a copy. `sync login` shows how many of them there are.
