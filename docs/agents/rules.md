# Rules, escalation and grants

> **EXPERIMENTAL.** Agent mode is implemented but not yet validated for production use.

A profile lists rules, one per relying party (RP). A rule sets two independent actions: `authenticate`
(sign in) and `register` (create a passkey). Each is `deny`, `allow` or `request`. A missing action is
`deny`.

```toml
[[agents.profiles.coding.rules]]
rp_id = "github.com"        # exact RP ID: a domain, no scheme, port, path or IP address
authenticate = "allow"
register = "deny"
```

| Action | What happens |
|---|---|
| `deny` | The request is refused before any credential is looked up. Never prompts. |
| `allow` | The daemon signs with no human step, once its other checks pass (origin, session, budget, audit). |
| `request` | The request waits for you. A desktop notification asks, and your answer decides. |

No request of the agent can choose, widen or skip a rule. That takes an edit of the config file, which an
agent that [runs as your Unix user](containment.md#same-user-and-different-user) can make too. There is no
human user presence or verification in an agent ceremony: `allow` supplies it from the validated
session, and the audit records the source as `agent`.

## Request: escalation

A `request` rule raises an escalation when the agent makes a request:

1. The daemon shows a notification with daemon-derived text only: profile, mode, principal, action, RP
   ID, origin and whether the approval is persistent. Nothing the page or the agent wrote is shown. (An
   agent can also ask before it navigates: [Asking in advance](#asking-in-advance).)
2. The notification has two actions: **Allow always** and **Deny**. A registration prompt has
   **Register once** and **Deny** instead (see [Registration](#registration)), and a prompt that only
   confirms an account **Allow this session** and **Deny** (see [Choosing an account](#choosing-an-account)). Only a click on the
   real notification server counts; no API, CLI or extension message can approve.
3. The web page's WebAuthn call stays pending while you decide. The wait lasts up to the page's own
   timeout (Chromium clamps it to between 3 minutes and 20 hours; 20 hours when the page sets none).
   `agents.escalation_timeout` sets a shorter cap.
4. **Allow always** stores a granted rule and the request continues. Later requests for that RP need
   no prompt.
5. **Deny**, or running out the clock, fails the request with `NotAllowedError` and starts a cooldown
   (10 minutes by default, `agents.escalation_cooldown`) during which requests for that RP are
   denied without a prompt.

Other limits: one prompt per profile at a time, a bounded queue behind it, and a cap on waiting
requests (4 per session and 16 per profile; one profile at its limit does not affect another, and a
global bound of 1024 only protects the daemon's threads). A request over a limit is denied and
audited. When a profile's share of the cooldown table (256 entries) is full, that profile's new
escalations are refused instead of evicting a cooldown; other profiles are unaffected. If
no notification server with action support is running, a `request` is denied immediately and audited;
`passless doctor --agents` warns about this. Headless hosts should use explicit `allow` rules.

Approval of a `register = "request"` rule permits exactly one registration, by the ceremony that
asked. It does not make registration permanent: when the credential is created, Passless stores
`authenticate = allow` for that RP, and the next registration prompts again. A rule with
`register = "request"` needs `authenticate` to be `allow` or `request`.

**An agent that shares your Unix user can drive your notification server** (`dunstctl`, `makoctl`) and
approve its own prompt. Passless cannot prevent this. The approval is only an integrity boundary when
the agent runs as a different user from the one who owns the notification bus. See
[Containment](containment.md#same-user-and-different-user). Registration at unlisted sites (below) is
affected the same way: with a shared UID it is a convenience and an audit point, not a security
boundary.

## Granted rules

An approved escalation is kept in `<agents.state_dir>/granted-rules/<profile>.toml` (by default
`$XDG_STATE_HOME/passless/agent`). The daemon owns the file; it is never your config. A granted rule
only ever turns `request` into `allow` for one exact RP, and only for the rule it was approved
through: a grant made under the `*` rule turns the wildcard's `authenticate = "request"` into `allow`
for that one RP and does nothing for an exact rule you add for the same RP later (that rule asks
again). It is permanent until you revoke it, and it becomes inert if you change the config rule to
`deny` or remove it. A profile holds at most
`max_granted_rules` of them (default 64, 1 to 256).

```bash
passless agent-admin grants list [--profile coding]
passless agent-admin grants revoke --profile coding --rp github.com --confirm
passless agent-admin grants clear --profile coding --confirm
```

`grants list` prints one table per profile with a header. `KIND` is `escalation` (an approved
sign-in) or `registration` (a credential the agent created, shown in `CREDENTIAL`), `RULE` is the
configured rule that permitted it: `exact`, or `*` for a grant under the wildcard rule, and `SOURCE`
says who raised the escalation: `ceremony` (a page did) or `pre_request` (the agent asked in advance,
see [Asking in advance](#asking-in-advance)). A grant that no page was behind has no origin, shown as
`-` in the table and as `null` in the JSON output, which has the same `source` values. Wildcard registration grants count
against `max_wildcard_registrations`; revoking one frees a slot (the credential stays until
`agent-admin credential delete`).

```text
coding: 3 rule(s), digest 5c1f...
  RP_ID            ACTION        KIND          RULE   SOURCE       GRANTED_AT            REQUEST   ORIGIN                   CREDENTIAL
  github.com       authenticate  escalation    exact  ceremony     2026-11-12T10:00:00Z  esc-0a1f  https://github.com       -
  new.example.org  authenticate  registration  *      ceremony     2026-11-12T10:05:00Z  esc-77aa  https://new.example.org  3b9c...
  docs.example.net authenticate  escalation    *      pre_request  2026-11-12T10:07:00Z  esc-91c0  -                        -
```

Revoking a grant revokes every active agent session (the next request prompts again), the same as a
policy change. Adding a grant does not. Use the RP's own controls too: revoking locally does not log
the agent out of the site. A store that is malformed or has the wrong owner or mode disables grants
for that profile and `passless doctor` reports it. A grant is inert, never consulted, when no rule
reaches its RP, its rule is now `deny` or `allow`, or a different rule reaches the RP now (a `*`
grant at an RP with an exact rule); `passless doctor --agents` and
`agent-admin profile check` list those as orphaned (a warning), and `doctor --agents` also lists the
stores of profiles that no longer exist. The destructive admin commands (`revoke`, `clear`) refuse to
run without `--confirm`.

## Registration

`register = "allow"` is the autonomous setting: the agent may create a passkey at that exact RP with
no prompt, and it is never valid on the wildcard or stored by an escalation (an approved escalation
only ever permits the one registration that asked, see `register = "request"` above). In `same-user`
mode the new passkey is written into your own credential store, so the profile must also be listed in
`acknowledge_same_user_registration`. In `isolated` mode it lands in the profile's own store. Keep
`register = "deny"` once enrollment is done.

### At most 512 passkeys

An agent creates no passkey in a store that has 512 or more, the same limit as in the
[sync](../raa/sync-server.md). Nobody is asked then, the page gets `NotAllowedError`, and the audit has the reason
`passkey_limit`. Sign-ins still work, and no passkey is deleted. In `same-user` mode your own passkeys count too, but you can
create more of them yourself: the limit is only for agents.

In Vault, other pods and the sync can store passkeys at the same moment. So the daemon counts again after it has stored
one, and takes it back if there are more than 512 now. The page then gets the same error, and can try again.

To let the agent create passkeys again, delete those that you no longer need until fewer than 512 are left:

- in the store of an `isolated` profile with `passless agent-admin credential delete`;
- in your own store with `passless client delete`;
- on a server ([RAA](../raa/README.md)) the files below `/data/fido2/<site>/`, followed by a restart, or
  [in Vault](../raa/vault.md) with `vault kv metadata delete`.

### In your own store

A same-user profile that may register at one site (`"request"` asks you first; `"allow"` does not):

```toml
[agents]
enabled = true
audit_path = "/home/alice/.local/state/passless/agent-audit"
acknowledge_same_user_registration = ["coding"]

[agents.profiles.coding]
mode = "same-user"
principal_user = "alice"
browser_cdp_expose = "port"

[[agents.profiles.coding.rules]]
rp_id = "github.com"
authenticate = "allow"
register = "request"
```

Without the acknowledgement the daemon refuses to start (`passless config check` shows the error).

Every registration prompt, for an exact rule or for `*`, is built to be hard to mistake for a
sign-in. The summary is "CREATE A NEW PASSKEY? (not a sign-in)", and the actions are **Register
once** and **Deny** (not "Allow always": one approval is one registration). The body names whose
store receives the passkey, whether the site is on your list, and how many passkeys that store
already holds for the site when the backend can count them without decrypting anything:

```text
Action: create a new passkey and register it at this site
Site: new.example.org (NOT on your list; matched by the * rule)
Origin: https://new.example.org
Stored in: YOUR passkey store (same-user profile "coding"), which already holds 1 passkey for this site
Approving allows this one registration, then lets the agent sign in here without asking.
Requested by: a page now, principal user alice
```

### Registration at unlisted sites

An exact rule is how you list a site. To let the agent also create a passkey at a site that has no
rule, give the `*` rule `register = "request"`. The profile must be `same-user` and listed in three
acknowledgements, one per risk: `acknowledge_global_same_user` (sign-in anywhere),
`acknowledge_same_user_registration` (writes to your own store) and
`acknowledge_global_registration` (creation at sites you have not listed). `register = "allow"` on
`*` is invalid: nothing lets the agent create passkeys anywhere with no human step.

```toml
[agents]
acknowledge_global_same_user = ["coding"]
acknowledge_same_user_registration = ["coding"]
acknowledge_global_registration = ["coding"]

[agents.profiles.coding]
mode = "same-user"
principal_user = "alice"
max_wildcard_registrations = 4                  # optional, 1 to 32, default 4
wildcard_registration_prompts_per_day = 3       # optional, 1 to 24, default 3

[[agents.profiles.coding.rules]]
rp_id = "*"
authenticate = "request"
register = "request"
```

What bounds it:

- **One approval, one registration.** The approval is not joinable and is bound to the page that asked.
  Afterwards Passless stores `authenticate = allow` for that one RP (`kind = registration`, `rule = *`),
  so the agent signs in there without asking, **with the passkey it created only**, never with one you
  already had at that site. The grant belongs to the `*` rule: it does not create an exact rule, and it
  becomes inert if the `*` rule's `authenticate` is set to `deny`, or if you later add an exact rule for
  that site (which then asks again; `doctor` lists the grant as inert).
- **A hard cap.** At `max_wildcard_registrations` wildcard registration grants (stored, or approved
  and still being written), a new request is refused without a prompt (audit reason `wildcard_registration_cap`). `agent-admin grants revoke`
  frees a slot.
- **A daily limit.** After `wildcard_registration_prompts_per_day` such prompts in a rolling 24 hours,
  further requests are refused without a prompt (`wildcard_registration_rate`). The count is in memory
  and restarts with the daemon. Registrations at exact rules do not count.
- **A profile-wide cooldown.** A deny, a timeout or the third withdrawal within 10 minutes starts the
  usual per-site cooldown and a cooldown for every wildcard registration of the profile
  (`agents.escalation_cooldown`, 10 minutes by default; audit reason `wildcard_registration_cooldown`),
  so a page that rotates through site names cannot make you click again and again.
- **Never `localhost`.** The wildcard does not match it; a `localhost` registration needs an exact rule.

**This is a convenience, not a security boundary, when the agent shares your Unix user.** The agent
could approve its own prompt (`dunstctl`, `makoctl`, a replaced server, input to notify-osd's dialog)
or edit the config. The prompt, the cap, the daily limit and the cooldown protect against a confused or
prompt-injected agent that works through the browser and its tools, and against accidents. Where
registration at unlisted sites must be a boundary, run the agent as a different Unix user from the one
who owns the notification bus ([Containment](containment.md#same-user-and-different-user)).

Residuals: a passkey added to a real account at the site stays there after you revoke it locally, so
remove it at the site too. With the `pass` backend, Git history keeps the credential file and its site
name. The prompt cannot show which account at the site the passkey is for.

## Asking in advance

By default a prompt appears only when a page's WebAuthn call reaches a `request` rule. A profile can
also let the agent ask first, before it navigates, so that you see one clear prompt instead of a page
that hangs. It is off until you list the actions in the profile:

```toml
[agents.profiles.coding]
pre_request_actions = ["authenticate", "register"]   # default []; either or both
```

A pre-request can only lead to an outcome that a `request` at the site could lead to, and only where
the live rules resolve the action at that site to `request`. It never widens a rule, never approves
anything by itself and never says whether you hold a passkey. The agent asks with the CLI, from any
shell tool, or with an MCP tool:

```bash
passless agent request-access example.org --profile coding --note "need to sign in to the docs"
passless agent request-access example.org --profile coding --register --json
```

```text
state: approved
rp_id: example.org
action: authenticate
message: ...
```

`--json` prints the status object (the MCP tool returns the same object): `state`, `rp_id`, `action`,
`expires_in_secs`, `retry_after_secs` and a daemon-written `message`. Every state is a normal answer
and exits 0:

| `state` | Meaning |
|---|---|
| `approved` | You approved. For `authenticate` a persistent grant exists (`SOURCE` = `pre_request`, no origin); for `register` a one-use approval waits (below). |
| `pending` | You have not decided yet. Run the same command again, with the same arguments, to see the decision: a repeat returns the state of the pending request and shows no second prompt. |
| `denied` | You denied it. The per-site cooldown starts, as for a page. |
| `expired` | It ended without a decision (timeout after 10 minutes or `agents.escalation_timeout`, a lost notification server, a policy change). |
| `already_allowed` | An `allow` rule or a grant already covers it; nothing was prompted. |
| `cooldown` | The site and action are in their cooldown after a recent deny or timeout. |
| `rate_limited` | This session has a request pending already, or asked more than 6 times in 10 minutes. |
| `not_requestable` | The live rules do not resolve the action at the site to `request` (a `deny`, no rule, or a localhost or invalid site), or, for `register`, this session does not own the browser. |
| `not_enabled` | The profile does not list the action in `pre_request_actions`. |
| `unavailable` | No usable notification server. |
| `busy` | Another request for the site is in progress, or a queue limit was reached. |

`--wait <secs>` (0 to 120, default 30) is how long the command waits for you before answering
`pending`. Inside a principal session (`passless agent run`) the call uses that session. Outside one,
the command runs itself in a fresh principal session for `authenticate`; such a session ends with the
command, which withdraws a request that is still pending, so use a longer `--wait` or call it from
inside the agent's own session. `--register` outside the session that owns the browser is an error.

The prompt is the usual one, with two daemon-written lines that say what is different. A sign-in
prompt adds `Requested by: the agent in advance (no page is waiting)` and its origin reads
`Origin: none yet`; a registration prompt says the same in its origin and requester lines. Nothing
the agent wrote is shown. `--note` (at most 200 bytes) is recorded in the audit log only, sanitized,
labelled agent-supplied wherever `agent-admin` shows it, and never put in a prompt: the prompt is the
one place the agent cannot write to, and a persuasive sentence in it would borrow its authority. The
agent has its own chat with you for explanations.

**Registration (`register`).** Approval is a one-use pre-approval token, in memory only. It is bound to
your profile, the site, the revocation epoch and the principal session that owns the browser, so the
request is only accepted from that session (or, under `browser_scope = "session"`, from any session
for its own browser). The first registration ceremony of that browser at that site consumes it (or
adopts the request while it is still pending), with no second prompt; a second registration prompts
again. It lasts 10 minutes at most and never outlives its principal session. It is dropped when its
session ends, its browser lease is revoked, a reload changes the policy of its profile, or `grants revoke` or
`grants clear` reaches the site. The audit records each token as `pre_approval.issued`, `consumed` or
`expired` with the reason. The prompt still counts toward `wildcard_registration_prompts_per_day` when the approval is lost this way, and `agent-admin profile check` shows how many of those prompts the last 24 hours used.

**Limits.** One pending pre-request and six per 10 minutes per principal session, and at most three
pending and twelve per 10 minutes per profile across all its sessions (a shell agent calling
`passless agent request-access` outside a session starts a new session each time, so only the
profile's bounds apply to it), and the same cooldown, caps, queue and daily limits as a page-raised
prompt. A pre-request occupies a waiting slot of its session.

**Shared browser.** With `browser_scope = "profile"`, every session attached to the shared browser
acts as the session that launched it, so any of them can use that session's pre-approval. Only
`browser_scope = "session"` keeps one agent's approval from another agent's browser.

**Same-UID caveat.** An agent that shares your Unix user can approve its own prompt (see above).
Asking in advance is a usability and audit feature, not a security boundary, in that deployment.

### Choosing an account

When you hold several passkeys at a site (two accounts at `linear.app`), a sign-in under `single`
fails because the daemon will not guess. A profile with `authenticate` in `pre_request_actions` lets the
agent say which account it means:

```bash
passless agent credential list --profile coding --rp-id linear.app    # or passless_list_accounts
passless agent request-access linear.app --profile coding --account bob --json
```

- **Listing.** `passless_list_accounts` (MCP, with `--with-access-tool`) and `agent credential list
  --rp-id` return the user names, display names and credential references of the passkeys this profile
  may sign in with at that site: the same candidates as a sign-in (pins and registration pins
  included). It answers only for a profile with `authenticate` in `pre_request_actions` and only for a
  site where a rule that is not `deny` applies (exact, or `*`), and is refused (`forbidden`) otherwise,
  without saying whether you hold a passkey there. This is the one
  place where the agent learns about your passkeys before a page asks; it never lists a site that a
  sign-in could not use. A user name is listed as the prompt shows it (one line, at most 64 bytes);
  two passkeys whose names would look the same (`bob`, and `bob` with an invisible character, or two
  long names that differ only past the cut) are listed as `bob (0123456789ab)` with the start of each
  reference.
- **Choosing.** `--account` (MCP: `account`) takes a user name or a credential reference. It must name
  exactly one of the listed passkeys (a listed `bob (0123456789ab)` works too); an unknown name, or a
  user name that two passkeys share, is an error that asks for the credential reference. Under `allow` (or a grant) the choice is recorded with
  no prompt (`already_allowed`, the message names the account). Under `request` the prompt names the
  account (`Action: sign in with a passkey as bob`) and the choice is recorded once you approve, even
  when the agent stopped waiting for the answer before you decided. At a
  site that matches through `*` the prompt is shown every time an account is chosen, even when a grant
  exists: a choice there counts only when you approved a prompt that named it. When the site is allowed
  already (`*` `allow`, or a grant), that prompt only confirms the account: its buttons are **Allow this
  session** and **Deny**, approving it writes no granted rule, and `max_granted_rules` does not limit
  it. Under `request` it is the usual **Allow always** prompt, which also grants the site.
- **Effect.** The choice lives in the daemon's memory only, never in the granted rules. It only
  narrows: a sign-in at that site, after the pin and the page's `allowCredentials`, uses the chosen
  passkey if it is still a candidate, and is denied (`credential_not_match`) if it is not. It never
  adds a passkey the rules exclude and never selects one when the page asked for another. The audit
  records `selection_rule = "session-account"`. The page sees nothing new: a mismatch is the usual
  `NotAllowedError`.
- **Lifetime.** It ends with the principal session that made it (its end or its `max_session_ttl`), a
  policy reload that changes its profile, or a revocation (`grants revoke`, `grants clear`). With `browser_scope = "session"` it applies to that session's browser only. With
  `browser_scope = "profile"` the browser is shared and so is the choice: the last choice for a site
  wins for every session attached to the browser. Use `browser_scope = "session"` when two agents of one
  profile must use different accounts at the same site.
- A sign-in without a choice is unchanged: `single` with two candidates still fails.

## The wildcard rule

```toml
[agents]
acknowledge_global_same_user = ["coding"]

[[agents.profiles.coding.rules]]
rp_id = "*"
authenticate = "request"
register = "deny"
```

`rp_id = "*"` matches every site. It is only valid in a `same-user` profile listed in
`acknowledge_global_same_user`. `register` is `deny` (the default) or `request` (see
[Registration at unlisted sites](#registration-at-unlisted-sites)); `register = "allow"` is invalid.
Selection is always `single`: when several accounts match, the request fails rather than choosing one,
unless you approved a prompt that named the account ([Choosing an account](#choosing-an-account)).
Every request still carries its concrete RP and origin and only that RP's credentials are considered.
Exact rules win over `*`; a request that matches through `*` is audited as `rule = "*"`. `localhost` is
never matched through the wildcard.

`*` with `allow` is the broadest authority Passless offers: the agent can sign in as you to any site
where you hold exactly one passkey. Prefer `request` on the wildcard and exact `allow` rules for the
sites you trust.

### Pins and the wildcard

The profile's `credential_refs` can be set together with `*`. The list **pins the exact rules only**:
an operation at a site with its own rule uses only the listed credentials (plus any the agent
registered there), and fails if none is usable, without ever falling through to `*`. An operation
that matches through `*` ignores the list and finds the credentials of that site, or only the ones the
agent registered there once it has registered one. A pin belongs to one site, so it only means
something at its own site. To pin a site, give it an exact rule; that rule can carry the same actions
as the wildcard (`authenticate = "request"`), so pinning never forces more autonomy.

```toml
[agents.profiles.coding]
credential_refs = ["<ref-for-github>", "<ref-for-gitlab>"]   # constrain github.com and gitlab.com

[[agents.profiles.coding.rules]]
rp_id = "github.com"
authenticate = "allow"

[[agents.profiles.coding.rules]]
rp_id = "gitlab.com"
authenticate = "allow"

[[agents.profiles.coding.rules]]
rp_id = "*"                       # every other site: discovery, one prompt per site
authenticate = "request"
```

Do not read the list as "the agent may only ever use these credentials". `passless agent-admin
profile check` and `passless doctor --agents` say what it covers:

```text
[ok]   pin_coverage: credential_refs (2) constrain the 2 exact rule(s); RPs matched by `*` use discovery
[warn] pin_health: warning: pin 689b6f6e0e41 belongs to new.example.org, which has no exact rule: inert (the `*` rule uses discovery, never the pins)
```

They also warn about a pin whose credential is no longer in the store (the exact rules fail closed
until it is restored or the pin is removed) and about an exact rule with no pinned credential in the
store. Pins are located from the store's file names, never by decrypting anything.

## Resolution order

For `authenticate`, the first match wins: exact `deny`; exact `allow`; exact or `*` `request` (upgraded
to `allow` if a granted rule exists for the RP that was approved through that same rule); `*` `allow`;
otherwise `deny`. When the upgrade rests on registration grants only (a "Register once" approval), the
agent may sign in with the credential(s) it created there and no other.

For `register`: exact `deny`; exact `allow`; exact `request`; `*` `request` (only in a profile with the
acknowledgements above); otherwise `deny`. `*` with `register = "allow"` is invalid and would resolve
to `deny` anyway.

`localhost` and `http://localhost[:port]` origins are valid for exact rules only, for both actions.

## Credential selection

`credential_selection` (profile or rule) is `single` (default: fail if several credentials match),
`first-matching`, `newest` or `credential:<ref>`. Which credentials are candidates depends on the rule
that matched:

| Matched rule | `credential_refs` | Candidates |
|---|---|---|
| exact | set | the listed credentials plus those registered at that site |
| exact | not set | every credential of the site |
| `*` | either | every credential of the site, or only those the agent registered there when it has registered any |

A pin (`credential:<ref>`) is applied next, then the site's `allowCredentials` list chooses within the
set, then an account the agent chose for the site ([Choosing an account](#choosing-an-account); it only
narrows, and an empty result is a deny), and the selector (`single`, `newest`, ...) breaks any remaining
tie. A credential created by an
approved registration joins the candidates of its site. The audit records where the candidates came
from as `credential_scope`: `pinned`, `discovered` or `registration_pinned`.

Migrating from older rule spellings: see [Migration](migration.md).
