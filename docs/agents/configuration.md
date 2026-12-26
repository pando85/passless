# Agent configuration reference

> **EXPERIMENTAL.** Agent mode is implemented but not yet validated for production use. Fields and
> validation rules may change.

Agent support is off by default. All configuration lives under `[agents]` in the main TOML file
(`~/.config/passless/config.toml`, or `PASSLESS_CONFIG`). Unknown fields and invalid values are
rejected when the config loads. For a minimal working file see the [Quick start](quick-start.md).

## `[agents]`

```toml
[agents]
enabled = true
audit_path = "/home/alice/.local/state/passless/agent-audit"
```

| Field | Meaning |
|---|---|
| `enabled` | Master switch (default `false`). |
| `audit_path` | Required when enabled. Owner-only directory for audit records; must not overlap any storage root. The top-level `audit_stdout = true` also writes them to standard output ([Audit](audit.md#collected-lines)). |
| `audit_max_mib` | MiB that the audit records may take: 16 to 1048576. Then [the oldest are deleted](audit.md#deleting-old-records), and a record says which. Default 0: no limit, nothing is ever deleted. Restart-only. |
| `reload_on_change` | Apply a change of the configuration file without the command ([Policy reload](#policy-reload)). Default `false`. Restart-only. |
| `restart_id` | Any text. A file with another one, or without it, [applies only with a restart](#policy-reload). For tools that write this file together with settings that the daemon does not know, such as those of `raa-gateway`. Default: none. |
| `browser_path` | Browser binary for profiles that set no `browser_command`. Unset, Passless detects one ([Containment](containment.md#supported-browsers)). |
| `browser_profile_mib` | MiB that the profile of each managed browser may take, with its cache and what websites store in it: 64 to 65536, default 512. See [The space of a browser](#the-space-of-a-browser). A policy reload applies it to new browsers. |
| `notify_user` | The user whose session bus receives escalation prompts. A root daemon needs it for `request` rules and it must differ from every `principal_user` and `browser_user`; a non-root daemon may only name its own user. Restart-only. |
| `state_dir` | Absolute path for persistent agent state, such as granted rules. Default `$XDG_STATE_HOME/passless/agent`, or `/var/lib/passless-agent` for a root daemon. Restart-only. |
| `escalation_timeout` | Seconds (1 to 72000) capping how long a request waits for a decision. Unset, the page's own timeout applies (up to 20 hours). Set it so a prompt nobody can answer, such as a closed or hidden dialog, ends in minutes. The human `security.notification_timeout` does not apply to agent prompts. |
| `escalation_cooldown` | Seconds (60 to 86400, default 600) during which a denied or expired escalation is denied without a prompt. |
| `allow_automatic_human_path` | Default `false`. See [Containment](containment.md#automatic-interaction-mode). |
| `acknowledge_global_same_user` | Profile names allowed to use a `*` rule. |
| `acknowledge_same_user_registration` | Profile names allowed to register into the human store. |
| `acknowledge_global_registration` | Profile names whose `*` rule may have `register = "request"`: creating a passkey at a site no exact rule lists ([Rules](rules.md#registration-at-unlisted-sites)). Needed in addition to the two above. |

An acknowledgement names a profile and grants nothing by itself; the rules stay the authority.
Acknowledging an unknown profile is an error, so stale names cannot survive a rename. An
`acknowledge_global_registration` entry whose profile has no `*` rule with `register = "request"` is a
warning (`passless config check`, `doctor --agents`, `agent-admin profile check`).

`[agents.limits]` sets the concurrency caps of the request server, read at start. A request over a cap
is answered `busy` (the page sees `NotAllowedError`), never dropped: `max_concurrent_requests`
(default 32), `max_requests_per_profile` (16), `max_requests_per_session` (8),
`max_requests_per_connection` (8), each 1 to 1024.

`[agents.quota]` limits what each user may use up in a day. `audit_mib_per_day` (0 to 1024, default 0: no limit) is what they
may write into the audit; over it, nothing new begins for them ([Audit](audit.md#a-quota-for-each-user)). A policy reload
applies another value at once.

The control sockets have fixed limits. The administrative socket handles 48 requests at once. Of
these, 16 are kept for revoking, locking, disabling, reloading, metrics and listing profiles and sessions:
with 32 other requests under way, a further one is answered `busy`. Beyond 48, connections wait.
Agents have connections of their own: 16 for each profile and 64 in all, and
further ones wait. A connection that sends no request within 10 seconds (1 second on the
administrative socket) is closed. Revoking a session or disabling a profile does not wait for the
requests of agents: a browser launch under way is cancelled. A browser gets 500 ms to end by itself.
Disabling a profile also closes the browsers that `agent-admin browser launch` started for it.

A session launches one browser at a time, and a profile with `browser_scope = "profile"` one in all.
A further request for a browser waits for that launch at most 40 seconds, and is then answered
`busy`.

A live session holds no connection, but each uses a process and some open files of the daemon. Close
to the daemon's limit of open files (`LimitNOFILE`, 1024 in `passless-agent.service`) new sessions and
browsers are refused as `busy` and agent connections wait, also those of MCP servers to the
[relay](browser-tools.md#pipe-mode): the rest is kept for administrative requests. For hundreds of
sessions, raise the limit. `max_concurrent_sessions` bounds the sessions of a profile.

`[agents.firecrawl]` lets agents read pages behind a sign-in as Markdown, through a Firecrawl server
that receives the session cookies ([Reading signed-in pages](browser-tools.md#reading-signed-in-pages)).
It is read by the MCP wrapper, on every call; a change of `sites` needs no restart.

| Field | Meaning |
|---|---|
| `url` | Base URL of the Firecrawl REST API, not of its MCP server. `https`, or `http` for a private address, a container name or a cluster-internal name. |
| `sites` | Domains whose session may be sent there, each with its subdomains. No `*`. The profile also needs a rule for the site whose `authenticate` is not `deny`. |
| `timeout` | Seconds one page may take (1 to 300, default 60). |

The API key, when the server wants one, comes from the environment of `passless agent mcp`:
`PASSLESS_FIRECRAWL_API_KEY`. The MCP server and the browser do not inherit it.

### The space of a browser

A browser's profile is in `browser_runtime_root`, usually in memory. `agents.browser_profile_mib` is the most it may take:

- Chromium gets a sixteenth of it for its cache, at most 32 MiB. It has another one of that size for compiled scripts, and
  small files take more on the disk. One site can store at most half of it; then it
  gets `QuotaExceededError`, as on a computer whose disk is full.
- Several sites together can store more than the limit. The daemon then ends this browser, deletes its profile and
  writes `browser_lease.revoke` with the reason `profile_over_limit` to the [audit](audit.md#other-records). The agent is told
  so when it asks for a browser again, and gets a new one with the request after that.
- A profile may also have one file for each 8 KiB of the limit, and at most 65536: 16384 at 128 MiB. Files that are deleted
  but still open count too.
- Directories nested deeper than 64 levels are not counted, so the daemon ends a browser with such a profile too, and its log says so.
  Chromium itself needs 7 levels, however deep a site nests its own.

The default of 512 MiB is new in 0.36.0; before, a profile had no limit. At 128 MiB, as in the RAA image and the Helm chart, one
site can store about 47 MiB in IndexedDB (never more than 64 MiB). That fits together with a long session at a hundred other sites:
102 MiB in a test. Two sites that each store that much fit in a short session, but after a long one the browser is ended.

The volume needs the limit for each browser that runs at the same time: with the default, 2 GiB for four. A browser that
finds it full does not start. One takes about 3 MiB for a small page and 50 MiB after eight large sites. If your agents use a
site that keeps a lot offline, such as a map or a mail program, choose a higher limit.

`--disk-cache-size` in a profile's `browser_command` wins over the daemon's. `--enable-features` there is joined with the
daemon's, but one in `chromium-flags.conf` has no effect in these browsers: Chromium reads only the last.

## Profiles

```toml
[agents.profiles.coding]
mode = "same-user"          # or "isolated"
principal_user = "alice"
browser_cdp_expose = "port"
max_session_ttl = 3600
max_operations = 32
credential_selection = "single"
```

| Field | Meaning |
|---|---|
| `mode` | `same-user` uses your credential store; `isolated` uses the profile's own. |
| `principal_user` | Unix user the agent runs as. |
| `rules` | Per-RP rules, see [Rules](rules.md). Missing rules deny. |
| `credential_refs` | Optional list of credential references (`agent-admin credential list`) that pins the sites with an exact rule. It may be combined with a `*` rule and never applies to a site matched through `*`: [Pins and the wildcard](rules.md#pins-and-the-wildcard). |
| `credential_selection` | `single` (default), `first-matching`, `newest` or `credential:<ref>`. A rule may override it. |
| `max_session_ttl` | Seconds of authority per session (1 to a year). It caps each principal session and its browser lease. Unset, a session lasts an hour and its browser 5 minutes. `passless agent mcp playwright` renews an expired session on its next browser tool call, through the admin socket with every check applied again; a revoked session, or one whose profile was disabled, is final. |
| `max_operations` | Shared budget of allowed ceremonies per session, 1 to 4096 (default 64). Only allowed requests count. |
| `max_concurrent_sessions` | Live principal sessions per profile: 1 to 64 (default 64). `0` means unlimited and is only valid with `browser_scope = "profile"`. A new session over the limit is refused with `profile '<name>' reached max_concurrent_sessions (<n>)`. Each MCP client process is one session: see [Several clients at once](browser-tools.md#several-clients-at-once). |
| `max_concurrent_grants` | Concurrent browser signing authorities (session grants) per profile: 1 to 1000 (default 5). Each browser launch holds one until its session TTL expires or its lease closes. Expired grants free their slot on the next launch, and closing a browser lease revokes its grant at once, so idle browsers do not exhaust the cap. At the cap a new launch is refused with `max concurrent grants exceeded (limit: <n>)` (Playwright sees the `grant_limit` class); raise this to run more browsers at once. |
| `max_granted_rules` | Granted rules per profile (default 64, 1 to 256). |
| `max_wildcard_registrations` | Wildcard registration grants (`kind = registration`, `rule = *`) the profile may hold: 1 to 32, default 4. At the cap a registration at an unlisted site is refused without a prompt. A value below the number already stored is valid; revoke grants to free slots. A warning when the profile's `*` rule does not request registration. |
| `wildcard_registration_prompts_per_day` | Registration prompts for unlisted sites per profile in a rolling 24 hours: 1 to 24, default 3. Beyond it the request is refused without a prompt. In memory; restarts with the daemon. A warning when the profile's `*` rule does not request registration. |
| `pre_request_actions` | Actions the agent may ask for before it navigates, with `passless agent request-access` or the `passless_request_access` MCP tool: a list of `"authenticate"` and `"register"` (no duplicates), default `[]` (off). It only lets the agent raise the usual prompt without a page: each action must still resolve to `request` at the site. A warning when no rule has the matching `request` action. See [Asking in advance](rules.md#asking-in-advance). |
| `browser_scope` | `session` (default; each session owns its browser) or `profile` (sessions share one; it closes when its owner session ends, and the others start their own on their next browser call). |
| `browser_command` | Browser executable and arguments. Optional: see `browser_path`. |
| `browser_user` | Unix user for the browser (needs a root daemon). Not allowed for `isolated`. In pipe mode under a root daemon it must differ from `principal_user` and the daemon user and must not be root. A non-root daemon cannot switch users, so there the browser runs as the daemon user (which is also the principal's): pipe mode then mediates and audits CDP but does not separate the browser from the agent. |
| `browser_runtime_root` | Runtime root for the browser; mode 0700, owned by the browser user. Unset, it is `$XDG_RUNTIME_DIR/passless/browser`, which the daemon creates when missing (only when the browser runs as the daemon's own user). A configured root is created by the daemon only as its last component, and only when its parent exists and is not writable by others; an existing one with the wrong owner or mode, or a symlink, is refused, never repaired. |
| `browser_cdp_expose` | `pipe` (default) or `port`. Pipe: the browser opens no port and the daemon filters every CDP message. The MCP servers (`passless agent mcp ...`) reach the browser through the daemon's [relay](browser-tools.md#pipe-mode), which needs `browser_scope = "session"`; anything else drives it through `passless agent browser-control` (every command audited; start it with `passless agent browser`). Port: the browser's own loopback endpoint, unfiltered, for tools that attach themselves (`connectOverCDP`, browser-use). |
| `browser_cdp_port` | Loopback port for port mode; `0` (default) lets Chromium choose. Leave it unset unless a tool needs that exact port: the MCP wrappers and `passless agent browser --env` (`PASSLESS_CDP_URL`) find the endpoint themselves. `passless agent mcp install` and `passless doctor --agents` print a note when a profile pins one. A launch is refused while another process (a browser you started with `--remote-debugging-port`, for example) holds the port on 127.0.0.1. Must be 0 when `browser_scope` is `session` and `max_concurrent_sessions` is above 1 (a shared `profile` browser may use a fixed port). |
| `start_url` | Optional `http` or `https` URL opened at start. |

`max_grant_ttl` is a compatibility bound on session grants. The daemon rejects Chromium
remote-debugging flags in `browser_command`: it owns them.

### Same-user and isolated storage

A `same-user` profile uses the daemon's human backend. Registration writes into your own store, so keep
it denied after enrollment. It must not set `storage`, except in an
[agents-only daemon](#several-people-in-one-agents-only-daemon).

An `isolated` profile requires its own storage; roots must not overlap the human backend, another
profile, the audit path or the granted-rules directory:

```toml
[agents.profiles.release]
mode = "isolated"
principal_user = "passless-release"
max_session_ttl = 300
max_operations = 8

[agents.profiles.release.storage.local]
path = "/var/lib/passless-agent/release/credentials"
pin_path = "/var/lib/passless-agent/release/pin"

[[agents.profiles.release.rules]]
rp_id = "git.example.com"
authenticate = "allow"
register = "deny"
```

Other backends: `storage.pass` (`store_path`, `path`, `gpg_backend`, `pin_path`, `git_sync`,
`git_auto_push`), `storage.vault` ([Passkeys in Vault](../raa/vault.md)) and `storage.tpm` (`path`, `tcti`, `pin_path`, and `portable` or
[`device_bound`](../TPM_DEVICE_BOUND.md)) when built with TPM support. For an isolated `pass` profile `git_sync` and `git_auto_push` default to `true` and are
independent of the top-level `[pass]` settings; a `same-user` profile without its own storage follows
the global ones. If two backends share one Git repository, a push from either can publish the other's
commits: use separate repositories.

#### Several people in one agents-only daemon

With `agents_only = true` there is no human authenticator, and a `same-user` profile may have its own
`storage`: one profile per person, each with that person's passkeys.

```toml
agents_only = true

[agents]
enabled = true
audit_path = "/data/agent-audit"

[agents.profiles.alice]
mode = "same-user"
principal_user = "passless"

[agents.profiles.alice.storage.local]
path = "/data/alice/fido2"
pin_path = "/data/alice/pin"

[[agents.profiles.alice.rules]]
rp_id = "example.com"
authenticate = "allow"
```

- The daemon creates the directories of a `local` store when they are missing. Its files are plaintext
  unless `encryption_key_file` is set: see [Encrypted local stores](../ENCRYPTED_LOCAL_STORE.md).
- Registration, sign-in and account listing use only the profile's store. The rules are the same as for
  isolated profiles: roots must not overlap, and every backend works. A profile without `storage` still
  uses the daemon's backend, so give every person's profile one.
- `*` rules and the acknowledgements work as for any `same-user` profile.
- **This separates passkeys by policy, not by process.** All profiles run under the daemon's Unix user
  and share the files, the administrative socket and the audit log. Whoever gets code execution as that
  user, through one person's browser for example, reaches everyone's passkeys. The container is the
  boundary: share an instance only between people who trust each other.
- `agent-admin credential delete` works on isolated profiles only. `credential list` shows the operator
  every profile's passkeys.

## Validation

Important fail-closed checks:

- `agents.enabled = true` requires `audit_path`; storage and audit roots must not overlap.
- `same-user` rejects `storage` unless the daemon runs agents-only; `isolated` requires it.
- A `*` rule requires `same-user`, the acknowledgement, `authenticate` of `request` or `allow`, and
  `single` selection. `credential_refs` may be set with it.
- `*` with `register = "request"` also needs the profile in `acknowledge_global_registration` and
  `acknowledge_same_user_registration`; `register = "allow"` on `*` is invalid (use `request`). An
  isolated profile cannot have a `*` rule.
- Same-user registration (`register` other than `deny`) needs the registration acknowledgement, and an
  exact RP unless it is `request` on the `*` rule above. `register = "request"` with
  `authenticate = "deny"` is invalid.
- `max_wildcard_registrations` and `wildcard_registration_prompts_per_day` outside their ranges are
  invalid.
- `pre_request_actions` with an unknown value or a duplicate is invalid; listing an action that no rule
  sets to `request` is a warning.
- RP IDs are exact DNS names: partial wildcards, IP addresses, public suffixes, schemes, ports and
  paths are rejected. `localhost` is allowed for exact rules only.
- A profile may have at most 32 RP rules unless it has a `*` rule.
- Duplicate RP rules and unknown fields fail.
- A profile whose rules are all `deny` is valid.

Older spellings: see [Migration](migration.md).

### Validate before restarting the service

```bash
passless config check                              # PASSLESS_CONFIG, else ~/.config/passless/config.toml
passless config check --config-path ./candidate.toml
```

`config check` loads the file the way the daemon does and runs the same validation (the `[agents]`
table, every profile rule, the acknowledgements, root overlaps, the backend and the audit directory),
prints the deprecation warnings and the advice about valid but suspect settings (wildcard registration
keys without effect, a stale `acknowledge_global_registration`) and ends with `ok`, or prints the error and exits non-zero. It needs no
running daemon, D-Bus or UHID, so run it before `systemctl --user restart passless`: a daemon that
refuses the file does not start. `passless doctor --agents` reports a rejected configuration as a
`FAIL` on its `config` check. With `agents.enabled = false` the profiles are not validated, as at
startup, and `config check` says so.

## Policy reload

`passless agent-admin policy reload <profile>` re-reads and validates the config file the daemon started from.

- Only `[agents]` is applied. The rest of the file counts at the next start, but it has to be valid too.
- An **invalid** file is rejected and the current policy stays in force.
- A change that needs a restart (`enabled`, `audit_path`, `audit_max_mib`, `reload_on_change`, `restart_id`, `limits`,
  `notify_user`, `state_dir`, `firecrawl`, `vault`, a new profile, or a profile's `mode`, `principal_user`,
  `browser_user`, `storage`, `browser_scope` or `max_concurrent_sessions`) is rejected the same way, and **nothing of
  the file applies**. If a profile is missing in such a file, its agents keep their access until the restart; the error
  and the log name these profiles.
- Otherwise the new policy is in force at once, for every profile: the name in the command only has to be one of them.
  For each profile, the daemon compares the policy that was in force with the new one, by their digests:
  - **The same:** its sessions and browsers continue. Comments, or rules in another order, change nothing.
  - **Changed**, tighter or wider: its sessions are revoked, its managed browsers closed, its pending escalations
    cancelled and its registration pre-approvals dropped. Operations in flight fail before key use. An agent that
    `passless agent run` started goes on, and its next browser has the new policy. An agent that uses the MCP server is
    told: its next browser call says that the browser was closed because the rules changed (`policy_changed`), and that
    its pages and sign-ins are gone. The call after that opens a new, empty one.
  - **Removed** from the file: access ends when the command returns. Its agents and browsers are ended, and it gets no
    new ones, also not with `profile enable`. It stays disabled until it is in the file again and the daemon restarts.
    Its passkeys are kept, but a user of the [sync server](../raa/sync-server.md) no longer reaches them.

What counts for a profile is each of its own keys, `pre_request_actions` included, its name in one of the
`acknowledge_*` lists, and the global settings `escalation_timeout`, `escalation_cooldown`, `browser_path` and
`allow_automatic_human_path`: a change of one of these ends the sessions of all profiles.

```mermaid
flowchart TB
    cmd["agent-admin policy reload"] --> valid{"valid, and no change<br/>that needs a restart?"}
    valid -- no --> keep["the old policy stays,<br/>the command fails with the reason"]
    valid -- yes --> each{"for each profile:<br/>is its policy..."}
    each -- "the same" --> stay["its sessions continue"]
    each -- "changed" --> ends["its sessions and browsers end;<br/>the next ones get the new rules"]
    each -- "gone" --> out["its agents and browsers end;<br/>no new ones until a restart"]
```

The log of the daemon names the changed profiles, and the audit has an `admin.policy_recompile` record for each.

With `reload_on_change = true`, the daemon reads the file every five seconds and does all this by itself when its content
changed and was the same twice, so that a file still being written does not count. To be sure, write a new file and
rename it to the old name. A file that it refuses is in the log once, as an error, and the old policy stays. Whoever may
write the file then decides the rules at once, also without the right to restart the daemon: give nobody else access to
it.

## Pre-flight

```bash
passless doctor --agents
passless agent-admin profile check coding
passless agent-admin policy check coding
```

Inside a principal session, `passless agent --profile coding capabilities` shows the authority the
profile actually has, including each RP's `authenticate` and `register` rule. Treat it, not a page
or a prompt, as the authority contract.
