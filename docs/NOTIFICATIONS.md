# Desktop notifications

Passless uses desktop notifications for local user interaction during FIDO2 ceremonies. Notification actions depend on the desktop notification daemon because the Freedesktop interface does not require every daemon to render actions as visible buttons.

When the browser cancels the request, for example because you used another security key or closed its dialog, the
notification goes away. Nothing is used or saved then, and it does not count as a refusal.

## How you answer

This is about the prompts for your own passkeys. For the prompts of agents see
[Supported notification servers](#supported-notification-servers).

| Server | Yes | No |
| --- | --- | --- |
| GNOME Shell, KDE Plasma and others that show actions as buttons | **Accept** | **Deny**, or close it |
| notify-osd (Ubuntu) | **Accept** | **Deny**. It adds **OK** and **Cancel** to every dialog: both refuse, and the prompt says so |
| Dunst, presence | Its action, by default a middle click | Close it |
| Dunst, verification and other questions | Accept in its menu, such as `dunstctl context` | Deny there, or close it |
| mako and quickshell | **A click on the notification** | Close it, in mako by default with a right click |

With mako and quickshell there is no button to read first, so each prompt begins with "A click means Accept. To refuse,
close this message." Look at the text before you click. What a click does in quickshell depends on your own shell configuration.

Passless takes an answer only from the notification server that shows the prompt. If that server ends or another one
takes its place while a prompt is open, the request is refused, and you can start it again.

This does not protect you from a program that already runs in your desktop session. With mako and quickshell, such a
program can put another text into an open prompt, and your click is then still the yes. On any desktop it could also
replace the notification server itself.

## Dunst

Dunst supports notification actions, but normally exposes them through its own interaction model instead of inline `Accept` / `Deny` buttons.

For **CTAP user presence (UP)**, Passless sends a single action on Dunst. Invoke the action on the Passless notification to confirm presence; Dunst uses middle-click for the default action by default, or you can use your configured `do_action` binding. Closing or dismissing the notification refuses the request.

For **user verification (UV)** and ordinary yes/no prompts, Passless keeps explicit actions instead of treating notification activation as approval. If Dunst does not render those actions visibly, use its action/context mechanism (for example `dunstctl context`) to choose the intended action.

This distinction is intentional: UP is an explicit presence/consent gesture, while UV has stronger verification semantics and should not be weakened by daemon-specific notification activation behavior.

## notify-osd

notify-osd (Ubuntu) does not advertise the `actions` capability, but it shows a notification with actions as a dialog with one button per action. Agent escalation prompts (`request` rules) work through that dialog: click **Allow always** or **Deny** (**Register once** or **Deny** on a registration prompt, **Allow this session** or **Deny** when it only confirms an account). `passless doctor --agents` reports notify-osd as OK with a note that it uses fallback dialogs.

notify-osd cannot close the dialog on Passless's behalf. When an escalation is withdrawn (the page aborted, the request timed out) its dialog may stay on screen; clicking it then does nothing. Every escalation prompt has its own action keys, so its old dialog never answers a newer one.

The same is true for the prompts of your own passkeys: when the browser cancels, the dialog stays, and does nothing any more.
A page that starts and cancels many requests can leave many such dialogs.

Only a mouse click on **Allow always**, **Register once**, **Allow this session** or **Deny** answers a prompt. A keypress that lands on the dialog (Enter or space on the focused button, Escape, the window's close button, **Cancel**, or notify-osd's own **OK**) closes it and is treated as a dismissal: the request is denied, and the denial puts it in the escalation cooldown. A keypress never approves. The dialog takes focus when it opens, so Enter typed in another window at that moment can dismiss it.

## Agent registration prompt

A `register = "request"` rule (on an exact RP or on the `*` rule, see
[Rules](agents/rules.md#registration)) raises a prompt that is built not to be mistaken for a sign-in.
The summary is `Passless: CREATE A NEW PASSKEY? (not a sign-in)`. The actions are **Register once** and
**Deny**, with the keys `register_once:<nonce>` and `deny:<nonce>` (a fresh 128-bit nonce per prompt, as
for sign-in prompts). Approval is one registration, not "always", hence the label. The body is seven
lines at most, all derived by the daemon, never from the page or the agent:

```text
Action: create a new passkey and register it at this site
Site: example.org (NOT on your list; matched by the * rule)
Origin: https://example.org
Stored in: YOUR passkey store (same-user profile "coding"), which already holds 1 passkey for this site
Approving allows this one registration, then lets the agent sign in here without asking.
Requested by: a page now, principal user alice
```

`Site:` says `(your rule for this site)` for an exact rule and `(NOT on your list; matched by the * rule)`
for the wildcard. `Stored in:` says `YOUR passkey store` for a same-user profile and `the agent's own
store (isolated profile "name")` for an isolated one. The count says `already holds N passkeys for this
site`, `already holds 1 passkey for this site` or `holds no passkey for this site yet`; it comes from the
store's file names, never by decrypting anything, and is left out when a backend cannot count that way.
It is shown to you only and never reaches the agent or the page.

A decision that does not belong to the prompt counts as a deny: `Register once` can only approve a
registration prompt, `Allow always` only a sign-in prompt and `Allow this session` only an account
confirmation. The minimum review delay applies to all three.

## Prompts the agent asked for in advance

When an agent asks before it navigates ([Asking in advance](agents/rules.md#asking-in-advance)), the
prompt is the same one with no page behind it. The sign-in prompt's body gains one line, so it is seven
lines in all, and its origin line reads `none yet`:

```text
Profile: coding (same-user)
Principal user: alice
Action: sign in with a passkey
Site: example.org (any page under this site)
Origin: none yet
Requested by: the agent in advance (no page is waiting)
"Allow always" is saved permanently.
```

A registration prompt keeps its six lines, with `Origin: none yet` and `Requested by: the agent in
advance (no page is waiting), principal user alice`. The buttons, keys and nonces do not change. Nothing
the agent wrote is shown: the `--note` of `passless agent request-access` goes to the audit log only.

When the agent names an account at a site it may sign in at already through `*` (allowed, or granted
earlier), the prompt only confirms that account ([Choosing an account](agents/rules.md#choosing-an-account)).
Its Action line names the account, its buttons are **Allow this session** and **Deny**, and its last
line says nothing is saved:

```text
Action: sign in with a passkey as bob
...
"Allow this session" lasts until the agent's session ends; nothing is saved.
```

## A passkey that cannot be opened

When a sign-in or a registration fails because a passkey of the site cannot be opened, or because the
passkey store cannot be read, a notification tells the site and the reason. The answer to the browser ends
the request for every security key. If you confirmed the request in Passless already, or entered your
PIN for it, the answer is given at once. Otherwise Passless waits until you close the notification, so
that you can use another key:

```mermaid
sequenceDiagram
  actor U as You
  participant B as Browser
  participant P as Passless
  participant K as Another security key
  B->>P: sign in
  B->>K: sign in
  P->>U: notification: which site, why, and what to do
  alt you use the other key
    U->>K: touch
    K-->>B: signed in
    B->>P: cancel
    P->>U: the notification goes away
  else you close the notification, or its time is over
    P-->>B: refused, which ends the request
  end
```

If the passkey was made for another setup of the TPM store, the notification says which one instead of how
to delete it: see [Passkeys that do not open](TPM_PORTABLE.md#passkeys-that-do-not-open).

The time is `notification_timeout`, 30 seconds by default. Without a notification server, or with
`PASSLESS_INTERACTION_MODE=automatic`, Passless answers at once. The silent questions that browsers and
`ssh-keygen` ask before the real request show nothing and never wait.

While the notification is open, sign-ins of agents with a [same-user profile](agents/same-user.md#latency)
wait, as they do during every other prompt of your authenticator.

## Credential folders that cannot be written

Passless doesn't save into a folder that is not safe from other users:

- **local and TPM:** the folder of a site, when others can read or write it. Folders created by older
  releases may be `755`.
- **pass:** a folder of the store, or one above it, when others can **write** to it. Git makes such
  folders (`775`) when you clone a store with umask 002. When others can only read it, Passless saves
  there. The entries are encrypted, but others can see the names of the sites. To hide them too:
  `chmod -R go-rwx ~/.password-store`.

On the human (USB HID) authenticator, Passless shows an error notification:

- at startup, with the folders;
- when a registration, or the sign-in counter update of an existing passkey, fails because of one,
  naming the site;
- for pass, when a [PIN](PIN.md) can't be used because of one.

All include the fix, for example `chmod 700 '<folder>'` or, for pass, `chmod -R go-rwx '<store>'`. The
startup check is also logged as a warning for every backend, agent backends included; agent-only daemons
show no notification.

## Supported notification servers

Agent `request` rules (escalation prompts) need a server that can show two distinct actions, **Allow
always** (**Register once** on a registration prompt) and **Deny**, and report which one was chosen. `passless doctor --agents` (the
`notification_bus` check) asks the server on the user's session bus for its name, version and
capabilities and applies the rule below. Without a usable server a `request` is denied at once and
audited; `allow` and `deny` rules never need one.

| Server | Escalation prompts | Why |
|---|---|---|
| dunst | Supported | Advertises `actions`. Actions are chosen through its action/context mechanism (see [Dunst](#dunst)). |
| mako | **Rejected** | It reports the version `0.0.0`, also in its newest releases (1.11), and a click on a notification only knows one default action. See [below](#agents-with-mako-or-quickshell). |
| notify-osd 1.0 (Ubuntu) | Supported, through its fallback dialog | No `actions` capability, but a dialog with one button per action, which keeps the keys distinct ([notify-osd](#notify-osd)). Another notify-osd version is not assumed to behave the same. |
| GNOME Shell, KDE Plasma | Supported if the shell advertises `actions` | Passes the capability gate; not exercised by the project's tests. |
| quickshell (reporting an empty version) | **Rejected** | Known to collapse distinct actions into one default action. |
| Any other server | Supported if it advertises `actions`, otherwise rejected | `the notification server does not support actions`. |

The gate is `server_support` in `cmd/passless/src/agent/escalation_prompt.rs`. A rejected server is not
a bug in the prompt: install a supported one (dunst is the simplest standalone choice) and
`passless doctor --agents` will show `notification_bus` passing.

### Agents with mako or quickshell

`request` rules do not work there: every request is denied at once. This also holds for asking in advance
(`passless agent request-access`), which needs the same prompt, and no command can approve in its place. You can:

- run another notification server, such as Dunst, or
- write an `allow` rule for the exact site and run `passless agent-admin policy reload`. The agent can then sign in there
  without asking you, every time, so do this only for sites where you want that.

Grants that you gave earlier through another server stay valid (`passless agent-admin grants list`). The prompts for
your own passkeys work with both.

An agent that runs as your Unix user can drive your notification server and approve its own prompt:
see [Containment](agents/containment.md#same-user-and-different-user).

## Without a desktop: automatic approval

When a passkey operation needs your presence or a verification by notification, Passless asks through the desktop
notification service. A trusted machine without a desktop can approve these prompts automatically instead:

```bash
PASSLESS_INTERACTION_MODE=automatic passless
```

For a systemd service, set the variable in its environment:

```ini
[Service]
Environment=PASSLESS_INTERACTION_MODE=automatic
```

> [!WARNING]
>
> `automatic` removes the human confirmation on purpose. User presence and verification by notification then succeed
> without anybody there. Use it only when you trust the host and every process that can reach the authenticator.

- The default is `desktop`. An unknown value is refused and never means automatic approval.
- A missing or broken notification service never turns on automatic approval.
- It changes only the confirmation of passkey operations. Yes/no questions, such as those for setting up a store or
  choosing a key, stay interactive. If a [PIN](PIN.md) is required, it is still required. Setting the
  first PIN needs no answer in this mode.
- Without a PIN, it lowers no [protection level](CRED_PROTECT.md#authorization-and-consent) and
  [exports](CREDENTIAL_BACKUP.md#without-a-desktop) no passkey. Set the PIN before you start this mode: in it, any program
  that can reach the security key can set the first one, and then do both.
- The [sync](raa/sync.md#the-question-on-the-desktop) sends passkeys to a new server without asking.
- Agents don't need it: their [rules](agents/rules.md) decide, and they may even
  [refuse to start](agents/containment.md#automatic-interaction-mode) with it. For a server, see
  [remote agent access](raa/README.md).
