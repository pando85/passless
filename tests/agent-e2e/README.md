# Agent delegation E2E harness

Real-browser tests for Passless agent delegation (ADR 0014): the daemon, its managed Chromium with the
agent extension, a test relying party that verifies every ceremony, and a scripted notification server.
Everything runs in a hermetic environment (temp `HOME`/`XDG_*`/`PASSLESS_*`, private D-Bus session bus).

## Run

```bash
make test-agent-e2e        # CI subset (scenarios tagged ci: true), Playwright Chromium, headless
make test-agent-e2e-pipe   # a few of them in pipe mode, most through the CDP relay
make test-agent-e2e-full   # all scenarios, all browsers, headless and headed (Xvfb)
tests/agent-e2e/run.sh E2E-01 E2E-06     # selected scenarios
```

`run.sh` builds the binaries once (`--features agent`, into `target/agent-e2e-bin`, so other builds cannot
replace them), wraps the run in `dbus-run-session` (and `xvfb-run -a` for headed variants), prints a
scenario x variant table, and exits non-zero on any `FAIL` or `XPASS`.

Before the first scenario, `lib/preflight.js` starts a plain browser under bwrap for every selected variant and fails
the run in seconds, with the browser's stderr, when that is impossible.

CI runner setup (Ubuntu 24.04+, `.github/workflows/rust.yml`, job `agent-e2e`): besides
`kernel.apparmor_restrict_unprivileged_userns=0`, the AppArmor profile for `/usr/bin/bwrap`
(`/etc/apparmor.d/bwrap-userns-restrict`) must be unloaded. It denies every capability inside bwrap, which makes
Chromium's own namespace sandbox abort (exit 134) when the browser runs under bwrap.

| Variable | Meaning |
|---|---|
| `AGENT_E2E_MATRIX` | `ci` (default) or `full` |
| `AGENT_E2E_BROWSERS` | comma list: `chromium` (distro), `pw-chromium`, `cft` (Chrome for Testing); negative controls `chrome`, `headless-shell`. Default `pw-chromium` (ci) or `chromium,pw-chromium,cft` (full) |
| `AGENT_E2E_HEADLESS` | `new`, `headed` or `both` (default `new` for ci, `both` for full) |
| `AGENT_E2E_EXPOSE` | the attach-mode axis (CDP exposure): `port`, `pipe` or `all`. Default `port` for ci (unchanged), `all` for full. See "Attach modes" |
| `AGENT_E2E_FILTER` | scenario ids (`E2E-01,6`); overrides the CI selection. Also accepted as `run.sh` arguments |
| `AGENT_E2E_ALLOW_SKIP=1` | a SKIP (missing browser, optional tool) no longer fails the run. Without it any SKIP, zero scenarios, or an unmatched filter id exits 1 |
| `AGENT_E2E_TIMEOUT` | overall limit in whole seconds (default 900 ci, 14400 full); exit 124 when it fires, whole run group stopped (TERM, then KILL after 20 s) |
| `AGENT_E2E_OFFLINE=1` | never download browsers (a missing browser is a SKIP, i.e. a failure unless allowed) |
| `AGENT_E2E_SEED` | `device` (default, also in CI): a browser registers the seeded passkeys on this run's own virtual security key. `store`: for a PC where this user cannot open that device; a helper writes them into the human store with the daemon's storage code, and the daemon restarts. This does **not** cover registration on the human device, and "no request reached the human device" then has no positive control. Scenarios that test the device (`humanDevice: true`: E2E-09, 43, 45, 46, 46/refused, 88) are counted as `SKIP-DEVICE`, which does not fail the run |
| `AGENT_E2E_KEEP=1` | keep the temp root; `AGENT_E2E_DEBUG=1` extra logging |
| `AGENT_E2E_PASSLESS_BIN`, `AGENT_E2E_NOTIFY_DOUBLE_BIN`, `AGENT_E2E_GATEWAY_BIN`, `AGENT_E2E_NO_BUILD=1` | use prebuilt binaries (all three, or none) |

Failure artifacts (daemon log, audit, config, RP state) are kept in `target/agent-e2e-artifacts/`.

## Attach modes (port and pipe)

ADR 0014 section 4.3 makes `browser_cdp_expose = "pipe"` the default and the hardened mode: the browser has no CDP endpoint,
and every command goes through the daemon's CDP filter, from `passless agent browser-control` or from an MCP server through the
relay. The matrix therefore has a third axis next to browser and headless/headed.

- A scenario declares the modes it supports: `exposeModes: ['port', 'pipe']` (default `['port']`). It runs once per
  (browser, headless, supported mode). `AGENT_E2E_EXPOSE=port|pipe|all` picks the modes of a run; `pipe` runs only the scenarios
  that support it. Variant names carry the mode whenever the run includes pipe (`[chromium/headless/pipe]`); a port-only run, such
  as the CI subset, keeps its old names and its exact scenario set. `report.js` prints one table per mode.
- `pinsExpose: 'pipe'` marks a scenario that writes its own pipe-mode profiles (E2E-52, 52/strict, 53, 54); it runs once per variant
  whatever the axis says.
- In pipe mode `stack.open(profile, url)` starts a principal session (`passless agent run`) that ensures the browser
  (`agent browser --wait`) and serves `browser-control` requests from a FIFO, and returns the same `b` shape as the port path.
  `b.page` is a `PipePage` (`lib/pipe-driver.js`): `evaluate`, `waitForFunction`, `goto`, `bringToFront`, `waitForLoadState`, built
  from flat sessions on page targets and `Runtime.evaluate`; `b.context.newPage()` is `Target.createTarget`. Nothing else is used:
  no CDP port, no Playwright connection. `b.pipe.control(method, params, sessionId)` is the raw call (E2E-52 uses the same).
  A call has a 30 s cap, so `evaluate` starts the function in the page and polls it with short calls; two tabs can have ceremonies
  in flight at once. The extension worker is hidden from the agent by design, so `assertInterceptionActive` judges the daemon's
  `browser-status` (`interception: attached`, `incognito_allowed`, `cdp_exposure: pipe`) and every scenario still asserts the
  agent-path audit records.
- Pipe-enabled: E2E-01 to 05, 07, 09, 12 (+/audit-rule), 13, 14, 15, 16, 17 (+/after-key-use), 23 to 30, 32 (+/abort), 33, 43, 48, 49,
  50, 51, 58, 59 (+/deny), 60, 61/localhost, 62, 63, 64, 66, 67, 82; pipe-only: E2E-52, 52/strict, 53 (the CDP relay: who may connect,
  what the filter refuses, a shared browser refused), 54 (grants revoke ends the principal session and its browser). Every other
  scenario stays port-only with a comment saying why: the tools that attach to a CDP endpoint themselves, and the ones that read or
  stop the extension worker (hidden in pipe mode), inherently need a port.
- `relay: true` marks a scenario where an MCP server drives the browser: E2E-34, 35, 36, 55, 57, 65, 68 to 72, 75, 77 to 81, 90, 91. In pipe mode
  it goes through the daemon's relay, with `browser_scope = "session"`.
- CI runs its subset in port mode, and then `make test-agent-e2e-pipe`, about a minute of scenarios in pipe mode: E2E-53 (the relay
  itself), E2E-34 (a sign-in through Playwright MCP), E2E-70 (one through the gateway), E2E-81 (the daemon reads the cookies for
  `passless_scrape`), E2E-91 (a relayed browser over its profile limit), and E2E-09 and 43, which need the human device.

## Prerequisites

Node 20+, `npm ci` (done by `run.sh`, again whenever `package-lock.json` changes), `openssl`, `dbus-run-session`, `dbus-send`, `bwrap` (unprivileged user namespaces), `flock`, `xvfb-run` (headed only), a Rust
toolchain, a C compiler (`cc`), and `/dev/uhid` access (`modprobe uhid`, user in the `fido` group, udev rule from `CLAUDE.md`):
the daemon always creates the human UHID device. This user must also be able to open new `/dev/hidraw*` security-key nodes: log in at
the desktop (logind grants them to the active session, not under the login screen), or add a udev rule as the CI workflow does. Browsers: distro `/usr/bin/chromium`; Playwright Chromium and
Chrome for Testing are downloaded once into `target/agent-e2e-cache/` (never into `~/.cache/ms-playwright`).

## Layout

- `lib/env.js` hermetic env and guards; `lib/daemon.js` config + daemon + product browser launch;
  `lib/browser.js` discovery and matrix; `lib/rp-server.js` + `pages/` test RP; `lib/tls.js` test CA and
  `rp-a.test` ... `rp-j.test` / `evil.test` via `--host-resolver-rules`; `lib/notify-double.js` (Rust tool in
  `tools/notify-double`); `lib/escalation.js` (helpers of the P7 escalation scenarios, and the pre-request prompt text); `lib/agent-session.js` (`passless agent request-access` outside and inside a principal session); `lib/mcp-client.js` minimal MCP clients (stdio, and Streamable HTTP for the gateway); `lib/gateway.js` `raa-gateway` in front of the wrapper; `lib/test-dns.c` (preloaded into the gateway) answers its lookups of `.test` hosts, so no scenario needs a DNS server; `lib/scenario.js` matrix, CI tags and xfail.
- `scenarios/e2e-NN-*.test.js` follow the catalogue in `docs/plans/agent-delegation-implementation.md`.
- `lib/helpers.js`: `extensionEndpoint` (bearer, socket and build version from the extension worker), `FramedClient`
  (the daemon's wire protocol v2: `hello`, `request`, `abort`), proxy-shaped request bodies, and the daemon log patterns
  of the sign transport (`TRANSPORT_LOG`) and of the human UHID device (`HUMAN_CTAP_LOG`).
- `stack.open(profile, url)` launches through the product path with `url` as the start URL (opened by the daemon only
  after the worker attached the WebAuthn proxy) and returns the start-URL tab, brought to the front; the browser's
  own `about:blank` tab is `b.blankPages`. `{startUrl: false}` navigates the blank tab instead (RPs the rules do not
  admit as a start URL). `lib/browser.js` `stopExtensionWorker` closes the worker target (`Target.closeTarget`).

## Escalation scenarios (P7)

A `request` rule escalates: the daemon's prompt child shows a notification on the private bus, and the scripted
notification double answers it. Stack options: `notify: {script: [...]}` (step N answers the N-th new notification, calls
beyond the list are `ignore`; `approve[:ms]`, `deny[:ms]`, `close[:ms]`, `ignore`; `approve` invokes the prompt's own approving key,
`allow_always:<nonce>` on a sign-in prompt and `register_once:<nonce>` on a registration prompt), `notify: false` (no notification server
on the private bus: escalation is denied `escalation_unavailable`), `agents: {escalation_cooldown: 2, escalation_timeout: N,
state_dir: '/abs'}` (raw `[agents]` keys; a 1 s cooldown is accepted by debug builds only), per profile `max_granted_rules`.
`stack.notify.stop()` waits for the double to exit (it owns `org.freedesktop.Notifications`); `stack.restartNotify({script})`
starts a new one with its own log (`notify-2.jsonl`). Approvals must be scripted at `approve:1500` or later: the daemon
accepts "Allow always" and "Register once" only 1000 ms after the notification was shown, and an earlier one is a deny.

Helpers (`lib/helpers.js`): `escalationEvents`, `grantedRuleEvents`, `denyReasons`, `grantsStore` (parsed grant store file).
Quirks: the escalation pre-check runs before the replay key, so a refusal (cooldown, caps, unavailable) consumes neither;
a deny, expiry or abort after the wait started consumes the key, so every retry uses a fresh challenge (the page helpers
fetch new RP options per call). `PASSLESS_INTERACTION_MODE=automatic` has no effect on escalation (E2E-44). After a grant
revocation or clear the daemon terminates the managed browsers (the admin-launched one too) and audits late use of the
old bearer as `bearer_revoked`, so a scenario launches a fresh browser (E2E-31).

CI subset: E2E-23, 24, 25, 27, 28, 29, 31, 48, 50, 58 to 66 (about 5 to 60 s each). Full matrix only: E2E-20/escalation (6 min
approval), 21 (3 min timeout), 26, 30, 43, 44, 49. E2E-26 proves sequential prompting in arrival order with four RPs; the queue
bound (1 active + 8 queued) needs several bearer sessions of one profile, which the harness cannot create (admin launch
returns the profile's live lease), so the bound is covered by the coordinator unit tests. E2E-44 sets
`agents.allow_automatic_human_path`; E2E-44/startup-refusal proves agents refuse to start without it (R19).

## Pins with `*` and registration at unlisted sites (ADR 0014 amendment, Phase 1)

`lib/daemon.js` writes the acknowledgements a rule needs: a `*` rule with `register` other than `deny` also gets
`acknowledge_global_registration` (next to `acknowledge_global_same_user` and `acknowledge_same_user_registration`); a profile's
`omitAck: ['global_same_user' | 'same_user_registration' | 'global_registration']` leaves one out to prove the daemon refuses the
config. Profile keys go through `extra`: `credential_refs` (pins, valid with `*`), `max_wildcard_registrations`,
`wildcard_registration_prompts_per_day`. A pin is a credential reference, which exists only after seeding, so such a profile is
configured with `stack.restartDaemon`. `daemon.adminPlain(...)` runs `agent-admin --output plain` (the grants table) and
`daemon.doctorAgents()` runs the offline `passless doctor --agents` and returns its checks. `lib/escalation.js` holds the registration
prompt's expected text (`REGISTER_SUMMARY`, `registrationBody`, `humanStoreLine`, `assertRegistrationActions`).

| ID | What it proves |
|---|---|
| E2E-27 (updated) | An exact-rule registration prompt: summary "CREATE A NEW PASSKEY? (not a sign-in)", the isolated profile's own store with its passkey count (none, then 1), **Register once** / **Deny** with `register_once:<nonce>` keys, a fresh nonce per prompt |
| E2E-28 (updated) | Daemon-derived text only for both kinds: the registration prompt (human store, count) and the sign-in prompt (**Allow always**); no page marker reaches either, seven lines at most, no expiry |
| E2E-58 | Pins with `*`: an exact RP signs only with its pin (allowCredentials cannot name another), an unlisted RP discovers through `*`; with the pinned credential gone (file removed, daemon restarted) the exact RP fails closed although another credential and the wildcard exist; `profile check` and `doctor --agents` print `pin_coverage` and warn in `pin_health`, and the agent's own `doctor` carries none of those checks; audit `credential_scope` `pinned` and `discovered` |
| E2E-59 | A same-user wildcard registration approved: the prompt names the human store, "NOT on your list; matched by the * rule" and the count, with Register once / Deny; the credential is in the human store; the grant is `registration` with rule `*` and the credential (audit, store file, `grants list` JSON and its plain table with a header); the next sign-in has no prompt and uses the new credential although the human already had one there (`registration_pinned`) |
| E2E-59/exact-later | A grant belongs to the rule it was approved through: after a wildcard registration the operator adds an exact `authenticate = "request"` rule for the site and restarts; a sign-in that names the human's passkey prompts (and a deny signs nothing) instead of using the old `*` grant with discovery, and `profile check` lists the grant as inert |
| E2E-59/deny | A deny starts the per-key cooldown and the profile-wide one: the same site and a second unlisted site are refused without a prompt (`escalation_cooldown`, `wildcard_registration_cooldown`), and an exact-rule registration of the profile still prompts and succeeds |
| E2E-60 | Cap and daily limit, each with a non-default value: the refusal comes without a prompt (`wildcard_registration_rate`, `wildcard_registration_cap`); revoking one grant frees a cap slot, the next registration prompts and the one after is refused again |
| E2E-61 | Config refusals (`*` with `register = "allow"`, each of the three acknowledgements missing, an isolated `*`); E2E-61/localhost: `localhost` is neither registered nor signed in through `*`, no prompt, store untouched |
| E2E-62 | Audit schema 4 across three profiles: every record is version 4, every operation record carries `credential_scope` (`pinned`, `discovered`, `registration_pinned`, null before selection) and a terminal repeats it, the three new `policy.deny` reasons, escalations with `rule = "*"` and `action = "register"`, and the `registration` and `escalation` grants with rule `*` |
| E2E-42/register | Local, optional (real dunst, like E2E-42): the registration prompt's summary and body as dunst displays them, the context menu offers **Register once** and **Deny** and not "Allow always", and choosing Register once completes the registration |

notify-osd 1.0 (the motivating server) cannot run in CI: the release checklist has a manual check on it (the fallback dialog shows
Register once and Deny, the body fits, only the nonced key from it decides).

## Agent pre-requests (ADR 0014 amendment, Phase 2)

`passless agent request-access` and the opt-in MCP tool ask for `authenticate` or `register` before the agent navigates; the
profile opts in with `extra: { pre_request_actions: ['authenticate', 'register'] }`. `lib/agent-session.js` has
`requestAccess(stack, profile, rp, {register, note, wait})` (outside any principal session: the command starts a fresh one) and
`agentCli`. A `register` approval binds to the principal session that owns the browser, so such a scenario uses
`stack.openOwned(profile, url)`: the same `b` as `stack.open`, from a principal session of an agent's own (pipe mode: the one
`stack.open` already starts; port mode: `passless agent run` that runs `agent browser --env --wait` and attaches Playwright),
plus `b.session.requestAccess(rp, opts)` and `b.session.cli(args)`, which run `passless agent ...` inside that session (the pipe
shell's FIFO serves `run:<script>` lines next to browser-control requests). `lib/escalation.js` has `preRequestSignInBody` and
`preRequestRegistrationBody` (the prompt text; `Origin: none yet` and `Requested by: the agent in advance (no page is waiting)` are
read from the daemon's source) and `SIGN_IN_SUMMARY`.

| ID | What it proves |
|---|---|
| E2E-63 | `request-access` for `authenticate`: approved (a fresh principal session), the prompt is daemon-derived text with `Origin: none yet` and `Requested by: the agent in advance`, a hostile `--note` is in no notification and, sanitized, in the audit, a grant with `source = pre_request` and no origin (store version 2) that signs in with no further prompt; denied, then a page's ceremony and a new request hit the cooldown without a prompt; `already_allowed`, `not_requestable` (deny rule, no rule) and `not_enabled` without a prompt; in the agent's own session `pending` (`--wait 0`), the same call again with no second prompt, `rate_limited` for a second site while one is pending, and `approved` when polled; `--register` outside a session is an error; `grants list` shows `SOURCE` and `-` in the table, and `null` for the origin in the JSON |
| E2E-64 | `request-access --register`: a one-use token (at most the session's remaining TTL) consumed by the next registration of the session's browser, with no second prompt, and a third registration prompts again; another principal session of the profile is `not_requestable`; a pending request is adopted by the page's registration (one prompt, no token); a token ends with its principal session (`session_end`), also at a short profile's session limit |
| E2E-65 | `agent mcp playwright --with-access-tool`: without the flag the tool is absent; with it `tools/list` is Playwright's tools in their order plus `passless_request_access` (then `passless_list_accounts`), the definition is the ADR's, a call before any browser exists returns `approved` with `expires_in_secs`, `isError` is false for `not_requestable` and true with a `ProtocolError` for a malformed call, Playwright's own tools and the registration through the browser work (the token is consumed by the session holder's browser), the flag is not passed to the server, and the tool fails fast while the daemon is down and works again on the same stdio session after a restart |
| E2E-66 | Audit schema 5: every record carries one version, 5 or later; `approval_source` (`null` on a grant, `pre_request` for a joined pre-request and a consumed token, `ceremony` for a page-raised escalation, repeated by the terminal record); escalation `source`, `principal_session_id_hash` and `origin: null`; `agent_note` sanitized and on one `requested` record only; `pre_approval.issued`, `consumed` (with the request) and `expired` with `session_end`, `policy_reload`, `lease_revoked` and `grant_revoked` (each triggered for real); the three new `policy.deny` reasons; no note in any prompt; the audit export labels `agent_note` (JSON `agent_supplied`, CSV column) |
| E2E-80 | Account selection: with `--with-access-tool` `tools/list` ends with `passless_request_access` and `passless_list_accounts`; listing an `allow` site returns both seeded accounts with their references, a `deny` site and a site without a rule are `forbidden` with no names, and so is every site for a `*` profile without `authenticate` in `pre_request_actions`; with two accounts and no choice a discoverable sign-in is a `NotAllowedError`; an unknown `account` is a `bad_request` that points at `passless_list_accounts`; `account: bob` answers `already_allowed` naming bob with no prompt, and the next sign-ins assert as bob, then a credential reference switches to alice; each is audited with `selection_rule = "session-account"`; a `*` profile always prompts (`Action: sign in with a passkey as bob`, buttons `Allow this session` and `Deny`, no "Allow always") and signs in as bob after approval, then alice after a second approval although `max_granted_rules = 1`, and no granted rule is stored or audited |
| E2E-95 | `--with-site-tools` with both MCP servers in an agents-only daemon: the tools are there only with the flag, after the server's own. `passless_list_sites` lists the `allow` site, puts `deny` and `request` under `not_allowed` (there is nobody to ask), names no site of another profile and takes no arguments. `passless_sign_in` says `no_passkey_request` for a page that waits for a click, `passkey_used` after the sign-in and for a page that asks by itself, each once; a denied site is not opened and is audited; a page of another site that asks for this RP ID makes no result; one that asks for its own gives `other_site` without a name; no text of a page is in an answer |

`ttl` (10 minutes) is not run end to end: a token capped by a short principal session ends with the session and is recorded as
`session_end` (E2E-64); the core unit tests cover `ttl`.

Containment (P10a): every managed browser runs under `bwrap --dev-bind / / --dev /dev --die-with-parent` (E2E-46 reads its
`/dev` through `/proc/<pid>/root`); E2E-46/refused disables bwrap and expects the launch refusal; E2E-46/session-scope is the
defect B1 regression (`browserScope: 'session'`; every other scenario uses `browser_scope = "profile"`). E2E-45/cdp-context
relies on the incognito seed; E2E-47/unloadable waits out the 30 s attach timeout.

Debug-build daemon hooks (set through `daemonEnv`): `PASSLESS_E2E_HOLD_REQUEST_MS` holds each request before its
ceremony (an abort or disconnect then lands before key use), `PASSLESS_E2E_HOLD_RESULT_MS` holds each successful
result after key use, `PASSLESS_E2E_OMIT_AGENT_EXTENSION` drops the generated extension directory (E2E-47),
`PASSLESS_E2E_UNLOADABLE_AGENT_EXTENSION` writes a service worker that loads but never connects (E2E-47/unloadable; a manifest the browser refuses to load blocks headed Chromium on a modal dialog before it opens its debugging port) and
`PASSLESS_E2E_DISABLE_BWRAP` makes the launcher treat bwrap as unavailable (E2E-46/refused);
`PASSLESS_E2E_SKIP_CDP_PORT_PROBE` skips the pre-launch probe of a fixed `browser_cdp_port`, so that E2E-56 meets the ownership
check after the launch (profile key `cdpPort` sets the fixed port).

E2E-76 (port mode) checks that the managed browser runs without `--remote-allow-origins`: a WebSocket upgrade with no
`Origin` (CDP clients) is accepted, one with a page origin is refused, and pages on another loopback port or at the RP
cannot open the browser endpoint.

E2E-87 checks that disabling a profile ends a browser that `agent-admin browser launch` started for it, and that none is
launched until the profile is enabled again.

## Agents-only daemon (ADR 0015, RAA W1)

`ctx.stack({ agentsOnly: true, ... })` starts the daemon with `--agents-only`: no UHID device, so `stack.daemon.hidraw` is null,
`stack.seedHuman` cannot be used (register through an `allow` rule instead) and `stack.daemon.humanHidrawAppeared()` says
whether a human node appeared anyway.

| ID | What it proves |
|---|---|
| E2E-67 | `--agents-only`: no human hidraw node; `allow` registers and signs in (same-user store), `deny` is NotAllowedError; a `request` rule's sign-in and registration are NotAllowedError at once and `request-access` is `unavailable`, all three audited `policy.deny` `headless` with no escalation record and no notification (the double would approve); audit schema 6. E2E-67/refused: agents-only without a profile refuses to start, naming `[agents.profiles.<name>]` |
| E2E-82 | Two people in one agents-only daemon: same-user profiles `alice` and `bob` with their own `storage` register at the same RP; each passkey is in its own store and the daemon's backend stays empty; each discoverable sign-in (`single`) finds only its own passkey; signing in with the other's credential is a `NotAllowedError` and an audited deny; `passless_list_accounts` returns the own account only and the other's reference is a `bad_request` (port). E2E-82/refused: the same profile without `--agents-only` refuses to start |
| E2E-83 | `PASSLESS_ENCRYPTION_KEY` with a profile's own `local` store: the passkey file is ciphertext without the account name; no process has the key in its environment; it signs in after a daemon restart; with another key the daemon refuses to start |
| E2E-84 | Multi-user sign-in with `storage.vault`: a real Vault (`vault` binary, else skipped), an identity provider and two users with only their OIDC tokens through `raa-gateway`. Each creates a passkey, which lands encrypted in their own Vault folder; after a daemon restart each signs in with their own; a repeated sign-in reads nothing from Vault; the store locks with the last session; a user unknown to Vault gets no session; no process has the key and no log has a token. `/two-daemons`: two daemons and gateways on one Vault sign in with one passkey, in turns and at once, and never use a counter twice |
| E2E-86 | Claim rules of `raa-gateway` (`[[oidc.rules]]`), with a stand-in identity provider: two people of a group share the profile `team`; one creates its passkey and both sign in with it, each in their own session and under their own name in the daemon's audit; a listed user of that group keeps their own profile and cannot use the team's passkey, nor the team hers; without the claim, blocked, or with another's session nobody gets in |
| E2E-94 | `raa-gateway` with two issuers: the people's provider and a cluster whose pods come with the token of their service account. A person and a pod each create and use the passkey of their own profile. A subject of the cluster with the same name as the person gets the pods' profile, not theirs, and neither can use the other's session. Tokens that one issuer signs in the name of the other, or with its audience or claims, are refused, also with a session's ID; both audits name the issuer |
| E2E-91 | `agents.browser_profile_mib` with two browsers. One site is refused more than half of the limit (`QuotaExceededError`) and the browser goes on; three sites together take it over the limit, and the daemon ends it alone (`browser_lease.revoke`, `profile_over_limit`), removes its profile and tells its agent why; the next call gets a new browser. The other browser keeps its page all the time |
| E2E-89 | `[sync]` of `raa-gateway`: a passkey registered elsewhere is sealed for the daemon (`lib/sync.js`, HPKE of its own, as a check of the format) and sent through the gateway with a token for the sync. It is `created`, then `unchanged`; the user's agent signs in with it and the counter rises. With another user's token it does not open; one sealed 700 s ago is `clock`; the agent's token does not open `/sync/v1`, nor the sync token `/mcp`; a passkey that an agent registered is `not_synced` and stays. Both audits name the user, no log has a token or the ID. `/vault`: the same with `storage.vault` (`vault` binary, else skipped) |

## Agent-browser easy path (P10b)

E2E-34/35 (Playwright MCP, `--isolated`), 36 (chrome-devtools-mcp), 37 (`connectOverCDP(PASSLESS_CDP_URL)`) and 41 (refused
browsers) run the real `passless agent mcp ...` / `agent browser` against the scenario's daemon (`lib/adapters.js`). `npx` is
`bin/npx`, a stand-in that runs the copies `package.json` pins (`@playwright/mcp`, `chrome-devtools-mcp`), so no scenario needs
the network. `AGENT_E2E_NPX_MODULES=<abs node_modules>` makes it run the copies installed there instead (another
`@playwright/mcp` version: `npm install --prefix <dir> @playwright/mcp@<version>`). E2E-57 stops and restarts the scenario's
daemon under a running `agent mcp playwright` (SIGTERM, then SIGINT for the graceful shutdown) and signs in again over the
same MCP stdio session; `daemon.stop(signal)` takes the signal. E2E-57/ttl lets the wrapper's session expire (profile key
`max_session_ttl`), signs in again (a renewed session and lease), then revokes it and checks that the wrapper exits. `agent browser` only works inside a principal session, so E2E-37 starts an agent as the product does
(`passless agent run -- /bin/bash <script>`). E2E-41 writes no `browser_command` (`noBrowserCommand`) and sets `agents.browser_path`
to stand-ins for branded Chrome and `chrome-headless-shell` (and to the real ones when installed).

E2E-38 (browser-use) and E2E-39 (agent-browser) are local and optional: without the tool they are recorded `SKIP-OPT`, which never
fails a run (`AGENT_E2E_AGENT_BROWSER`, `AGENT_E2E_BROWSER_USE_PYTHON` name the tools). E2E-42 needs `dunst` and a display (headed
variants under Xvfb). E2E-40 is the matrix itself: `AGENT_E2E_MATRIX=full tests/agent-e2e/run.sh E2E-01 E2E-23 E2E-34` runs the
core flows on every browser, headed and headless.

## Remote MCP gateway (RAA POC)

E2E-68 to 71 run `tools/raa-gateway` (`docs/plans/raa-poc.md`) in front of the real `passless agent mcp playwright`, port
mode only. `stack.gateway({ tokens, server, idleTimeout, allowTools, withAccessTool })` (`lib/gateway.js`) creates the tokens with
`raa-gateway token create` and starts `serve` on `127.0.0.1:0` with the daemon's hermetic environment and `bin/npx` first on
`PATH`; its token file is in `work/`, its audit and log in `logs/`. The gateway labels each wrapper it spawns with
`PASSLESS_AGENT_EXTERNAL_PRINCIPAL=token:<id>`. `gw.client(token)` is an HTTP MCP client.
E2E-68: 401 without a valid token, sessions bound to their token (404), revocation ends the live session; E2E-69: tool
allowlist (hidden, refused, audited, never forwarded); E2E-70: register and sign in at `/login` using navigate, type, click
and snapshot only; E2E-71: `DELETE /mcp` and the idle timeout end the wrapper, principal session and browser; E2E-72 (RAA
V1): two tokens, one session each, and the daemon audit attributes `principal.launch`, the lease, the signatures and
`principal.exit` of each session to its own `token:<id>`; E2E-72/unlabelled runs `agent mcp playwright` over stdio without a
label: launch and exit are audited, no record is attributed. All are in the CI subset (5 to 10 s each). E2E-75 (local, like E2E-36) runs `serve --server chrome-devtools` in front of the real
`passless agent mcp chrome-devtools`: the filtered tool list, `evaluate_script` and `navigate_page.initScript` refused, the
external principal in the wrapper's environment, and a passkey sign-in with navigate, snapshot, fill and click only.
E2E-77 (RAA V1 security review): navigation URLs naming the gateway host (every spelling of loopback, `localhost`,
link-local) or another scheme than http(s) are refused (-32602, audit `url_refused`) and never reach Playwright MCP or a
loopback listener.
E2E-78 (RAA V1 security review): Playwright file arguments (`filename` of screenshots and snapshots) are refused and hidden;
each wrapper and its Playwright MCP server run in a private `raa-session-*` directory removed with the session, with the
gateway's environment reduced to its allowlist.
E2E-79 (RAA V1 security review): against the real Playwright MCP, requests other than ping, tools/list and tools/call
get -32601, other notifications than `notifications/initialized` are dropped, client responses get 400, each audited as a
refusal; an `initialize` advertising roots, sampling and elicitation still opens a working session.
E2E-81 (ADR 0015, Firecrawl): with `[agents.firecrawl]` the gateway lists `passless_scrape`; it is refused before a sign-in,
at a site outside `sites` and at local URLs without a request to Firecrawl; after a passkey sign-in it returns the private
page, and the session cookie reaches Firecrawl only, never the result, the gateway's log or its audit.
E2E-81/cross-user: tokens `alice` and `bob` with their own profiles and stores, in one agents-only daemon; `bob`'s
`passless_scrape` finds no session at a site where only `alice` has signed in, and is refused at a site only her profile allows,
and is refused with `alice`'s session ID, all with no request to Firecrawl; once both have signed in, each scrape sends its own
user's cookie and returns their page.
E2E-85: tokens `alice` and `bob` with the same `request` rules, in one daemon and gateway. An approval for `alice` does not let
`bob` sign in, and his list of sites does not show it. His requests get prompts and answers of their own; his deny, his cooldown
and the end of his session leave her pending request alone; his registration does not use the one she holds an approval for; his
token with her session ID asks for nothing. E2E-85/revoke: both hold a grant for the same site; revoking one leaves the other
signing in without a prompt, both ways.
E2E-90: a client of MCP 2026-07-28, which has no sessions, in front of both real MCP servers: the agent opens a browser with
`passless_open_browser` and names it in every call, creates a passkey and signs in with it, has a second browser that is not signed in, and is
told to open one after its browser has ended.
E2E-88: `passless client list` and `rename` wait for a verification prompt that is answered after 600 ms, while the daemon sends
CTAPHID keepalives.
E2E-92: the question before the first PIN, with `passless client pin set` and in Chromium's own dialog. Refused or closed, it sets
no PIN, and the next request is served, also after a client that was killed. Without notifications the PIN is refused, and in
automatic mode nobody is asked.

## Expected failures

```js
scenario({ id: 'E2E-06', title: '...', ci: true, xfailUntil: 'P6', xfailMatch: /expected error text/, xfailReason: 'why' }, async ctx => { ... });
```

A tagged scenario whose failure message matches `xfailMatch` is reported `XFAIL`; any other failure is a `FAIL`; an
unexpected pass is `XPASS` and fails the run, so the tag must be removed when the phase lands. `BASELINE.md` records
the current results.

## Hermeticity

- `run.sh` scrubs the environment (temp `HOME`/`XDG_*`, no `DISPLAY`/`WAYLAND_DISPLAY`/`XAUTHORITY`; only headed
  variants get Xvfb's `DISPLAY`) and starts a private bus from a minimal config with no service directories, so no
  real session service can be activated. `SMOKE-02` and every scenario assert only the bus and notify-double are on it.
  The real bus address is passed as `AGENT_E2E_REAL_BUS` only so the harness can refuse it.
- A path resolving inside the real config/state/data/runtime dirs aborts the run. `lib/guard.js` fingerprints the
  real Passless dirs, the password store, native-messaging dirs, `~/.cache/ms-playwright` and the Chromium profile before
  and after. It leaves out what `git fetch` writes in the password store: a running Passless fetches before a sign-in.
- Processes are tracked by process group and process tree; after each scenario any process still mentioning the run's
  temp root fails the scenario.
- Seeding a human credential runs a plain browser under `bwrap` with a private `/dev` containing only this daemon's own
  hidraw node, identified through sysfs. If it cannot be identified unambiguously (e.g. another Passless instance starts
  at the same moment) the scenario fails with a clear message.
- TLS material is per run (`AGENT_E2E_TLS_DIR`); browser and build caches are locked with `flock`.
