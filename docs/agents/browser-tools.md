# Browser tools

> **EXPERIMENTAL.** Agent mode is implemented but not yet validated for production use.

Passless starts and owns the browser: a managed Chromium with the interception extension, one per
principal session. Your tool attaches to it over CDP. Never start a second browser: a browser the
daemon did not start has no interception, and its WebAuthn calls go to whatever authenticator the
browser finds. The two MCP servers work with any `browser_cdp_expose`; the other recipes below need
`"port"` (see [Quick start](quick-start.md)), because with the default `pipe` the browser has no
endpoint of its own ([Pipe mode](#pipe-mode)).

The browser belongs to a principal session and closes when that session ends. A tool that runs
inside the session (started by `passless agent run --profile P -- <command>`) can ask for the
browser with `passless agent browser`. The MCP adapters start a session of their own.

| Tool | How | Status |
|---|---|---|
| Playwright MCP (primary) | `passless agent mcp playwright` | Tested: E2E-34 and E2E-35 (`--isolated`) |
| chrome-devtools-mcp | `passless agent mcp chrome-devtools` | Scenario E2E-36, local-full matrix only |
| Playwright library | `connectOverCDP(PASSLESS_CDP_URL)` | Scenario E2E-37 |
| browser-use | `cdp_url` | Optional local scenario E2E-38 (runs only when browser-use is installed) |
| agent-browser | `--cdp` | Optional local scenario E2E-39 (runs only when agent-browser is installed) |
| Stagehand | `cdpUrl` | Documented only, not tested |

"Scenario" means an end-to-end test exists in `tests/agent-e2e`; a tool marked optional is skipped,
not failed, where it is not installed.

## Playwright MCP

```bash
passless agent mcp --print-config claude-code     # or opencode, cursor, vscode
passless agent mcp playwright --profile coding --print-config claude-code   # the same entry
```

The entry is named `playwright` (the name `agent mcp install` writes, so Claude Code's tools stay
`mcp__playwright__*`; `chrome-devtools` for `--server chrome-devtools`). It is refused for a
pipe-mode profile with `browser_scope = "profile"`, as the adapters refuse it ([Pipe
mode](#pipe-mode)). Remove an old entry before pasting, or you will have two servers. The entry runs `passless agent mcp playwright --profile <name>`, which runs `npx --yes
@playwright/mcp --cdp-endpoint <endpoint>` as its own child and starts a principal session for the
profile, which answers Playwright MCP's discovery requests. The browser starts on the first
discovery request from Playwright MCP, not when the server starts.

The server survives a daemon restart or upgrade: the process your MCP client started keeps the stdio
connection and the Playwright MCP server. While the daemon is down, browser tool calls fail at once
with `passless daemon unavailable, retrying ...`; the first browser tool call after it is back starts
a new principal session, with the new daemon's policy and grants, and a new browser. The pages of the
old browser are gone, as after any restart. The same happens when the session reaches the profile's
`max_session_ttl`: the next browser tool call starts a new session and browser, once per expiry (a
renewed session that expires before it is used is not renewed again: the TTL is too short). A
session that the running daemon ends on purpose (`agent-admin principals revoke`, or its profile
disabled or removed) is not renewed: the server exits and the client must restart it. This needs the
session to run as your own Unix user; for a profile whose sessions run as another user the server runs
inside the session, as that user, and exits with the daemon or when the session expires.

- `--profile` may be left out when exactly one profile is configured.
- Pass options through to Playwright MCP after `--`. For contexts that Playwright creates over CDP
  use `--isolated`: `passless agent mcp playwright --profile coding -- --isolated`. The extension is
  allowed in incognito in the managed browser, so isolated contexts stay intercepted.
- Pin the package: `--package @playwright/mcp@<version>` (an exact version such as `@0.0.83`). Without
  it, or with a tag such as `@latest`, `npx` takes whatever the registry serves at that moment. `--npx <absolute path>` names `npx`; by default it is the first `npx` on `PATH`,
  which must not be writable by group or others.
- `--url <URL>` opens a page once the extension is attached.
- `--with-access-tool` adds the `passless_request_access` and `passless_list_accounts` tools
  ([below](#asking-before-navigating)).
  `--print-config` prints it in the entry only when you pass it too.
- `--with-site-tools` adds the tools `passless_list_sites` ([below](#where-the-agent-may-sign-in)) and `passless_sign_in`
  ([below](#signing-in-with-a-result)); also with chrome-devtools-mcp and `--print-config`.
- The adapter hands the bootstrap bearer to Playwright MCP through an environment variable, never an
  argument.

`--print-config` prints an entry only. To pass `--isolated`, add `"--", "--isolated"` to its `args`.
The entry's `command` is the absolute path of the running `passless`; if passless cannot tell it, the
entry says `passless` and the MCP client must find it on its `PATH` (`cargo install` puts it in
`~/.cargo/bin`), or you put the absolute path there. The first call runs `npx --yes @playwright/mcp`,
so it needs Node and network. The managed browser is headless by default; for a visible one set the
profile's `browser_command` to the browser's absolute path with no arguments
([Containment](containment.md#supported-browsers)).

### Switching from a plain Playwright MCP

A plain `npx @playwright/mcp` entry starts a browser of its own: passkeys in it reach your human
authenticator, not the agent policy (`passless doctor --agents` warns about it). One command rewrites
such entries, and chrome-devtools-mcp entries, to the wrapper; the agent keeps the same tools. A file
with no such entry gets a new `playwright` entry instead (below).

```bash
passless agent mcp install --client opencode --user --profile coding          # dry run: prints a diff
passless agent mcp install --client opencode --user --profile coding --yes    # write, after a backup
```

- `--client opencode|claude-code`; `--user` (the default) or `--project <DIR>`. Files: opencode
  `$XDG_CONFIG_HOME/opencode/opencode.json` (`~/.config/opencode/opencode.json`) or
  `<DIR>/opencode.json`; Claude Code `$CLAUDE_CONFIG_DIR/.claude.json` (else `~/.claude.json`) or
  `<DIR>/.mcp.json`.
- With `--user` on Claude Code the entries `claude mcp add` keeps per project (local scope, no
  `--scope`: `projects.<path>.mcpServers` in the same file) are rewritten too; the report names the
  project of each.
- **No entry yet:** the command adds `mcpServers.playwright` (Claude Code: `type: stdio`, `command`,
  `args`) or `mcp.servers.playwright` (opencode: `type: local`, `command`), running `passless agent mcp
  playwright --profile <p>` with the same absolute `passless` as a rewrite. It is a dry run too; `--yes`
  writes it with the same backup and atomic write, and only the new member is inserted, in the layout
  of the file (a missing `mcpServers` is added the same way). Nothing is touched when a Passless entry
  exists already, and it refuses when a server named `playwright` exists that is not a Playwright MCP.
  A missing project `.mcp.json` or `opencode.json`, a missing opencode user file, and a missing
  `~/.claude.json` (or `$CLAUDE_CONFIG_DIR/.claude.json`) are created; an existing file is never
  truncated or reformatted, and a missing `CLAUDE_CONFIG_DIR` directory is an error, not created.
- Found: `@playwright/mcp` and `chrome-devtools-mcp` started with `npx`, `pnpm dlx`, `bunx`, `yarn dlx`
  or a local `playwright-mcp` binary. Each is rewritten in place; its other keys (`env`,
  `enabled`, `timeout`) stay, and so does its package spec (as `--package`): an exact pin such as
  `@playwright/mcp@0.0.83` keeps the version, while `@latest` is only a tag that npx resolves again
  each time.
- Without `--profile`, the only profile with `browser_cdp_expose = "port"` is taken, or when there is
  none, the only profile in pipe mode. A pipe-mode profile with `browser_scope = "profile"` is refused.
- The wrapper runs `npx`, so `pnpm dlx`, `bunx` and `yarn dlx` entries become the same package through
  `npx` (an absolute `npx` path is kept as `--npx`).
- Flags that suit an attached browser pass through after `--` (`--isolated`, `--viewport-size`,
  `--caps`, `--output-dir`, ...). Dropped, with a note each: `--browser`, `--executable-path`,
  `--user-data-dir`, `--cdp-endpoint`, `--cdp-header`, `--extension`, `--endpoint`, `--device`,
  `--mobile`, `--no-sandbox`, `--headless` and `--headed` (headed or headless comes from the Passless
  profile). For chrome-devtools-mcp the launch flags (`--browserUrl`, `--executablePath`,
  `--headless`, `--isolated`, ...) are dropped.
- The entries run the first `passless` on `PATH` (so a dev build can install entries for the packaged
  one), else the running executable; `--passless-path <ABS>` overrides. The command notes a differing
  choice, warns about a path inside a cargo `target/` directory, and refuses a `passless` without
  `agent mcp playwright`.
- `--yes` backs up to `<file>.passless-backup-<UTC timestamp>`, then replaces the file atomically with
  the same permissions. Running it again reports `already uses Passless`. Only the two values of each
  entry change; the rest of the file stays byte for byte.
- A file with comments or trailing commas (JSONC) is never rewritten: the command prints the entries
  to paste instead and refuses `--yes`.
- `--skill` installs or refreshes the bundled `passless-agent` skill for the client (a differing copy
  is backed up first).
- `--with-access-tool` writes `--with-access-tool` into the Playwright entries it rewrites or adds, so
  the agent can ask before it navigates ([below](#asking-before-navigating)). An entry that already runs
  through Passless is not changed: add the flag to its `args` by hand. chrome-devtools entries never
  get it.

Restart the client afterwards. `passless doctor --agents` should now report the entry as running
through Passless.

### Multiple accounts and repo-level MCP entries

**One Claude Code account.** Install at user scope: every project of the account then has the
Passless-backed `playwright`.

```bash
passless agent mcp install --client claude-code --user --profile coding --yes
```

**Two accounts** (`CLAUDE_CONFIG_DIR`). Each account keeps its user-scope servers in
`$CLAUDE_CONFIG_DIR/.claude.json` (else `~/.claude.json`), so install once per account, with the
variable set as the account's `claude` runs with it:

```bash
passless agent mcp install --client claude-code --user --profile coding --yes
CLAUDE_CONFIG_DIR=~/.claude-personal passless agent mcp install --client claude-code --user --profile coding --yes
```

Both entries can name one Passless profile, or each account its own profile (`--profile`). Sharing one
means one rule set and one budget of sessions (see [Several clients at
once](#several-clients-at-once)); separate profiles keep the rules and the audit trail per account.
`passless doctor --agents` honours `CLAUDE_CONFIG_DIR`: run it with the account's variable.

**Precedence.** Claude Code resolves a server name from local scope first (`claude mcp add` without
`--scope`, stored in `projects.<path>.mcpServers`), then the project's `.mcp.json`, then user scope. A
repository that ships its own plain `playwright` entry therefore overrides your user-level one, and the
agent gets a browser of its own, not the managed one. `passless doctor --agents` warns when it sees
this (`mcp_shadow`). The fix depends on whose repository it is:

- Your own repository: remove the `playwright` entry from its `.mcp.json`, or rewrite it with
  `passless agent mcp install --client claude-code --project . --profile coding --yes`. That writes
  your absolute `passless` path and profile into the file, and leaves a backup file beside it, so do
  not commit that for a shared repository.
- A shared repository you cannot change: override it locally, for you only. The doctor prints the JSON;
  the command has this shape:

  ```bash
  claude mcp add-json playwright --scope local '{"type":"stdio","command":"/usr/bin/passless","args":["agent","mcp","playwright","--profile","coding"]}'
  ```

  A local entry wins over the repository's, and only in that project's directory.

**opencode.** The global `~/.config/opencode/opencode.json` (`--user`) and a project's `opencode.json`
(`--project`) are merged, the project's winning, so a project entry named `playwright` can shadow the
global one (the doctor warns, less certainly than for Claude Code). Install into whichever file wins
for that project, or remove the project entry.

**Restart running sessions.** A client reads its MCP servers when a session starts. After `install`,
or a change to `.mcp.json`, restart the Claude Code or opencode sessions that are already running.

### Several clients at once

Each MCP client process that starts `passless agent mcp playwright` is its own principal session of the
profile, and by default (`browser_scope = "session"`) its session owns its own managed browser. Two
Claude windows, Claude and opencode, or two accounts on one profile therefore each get a separate
browser, which does not see the other's pages, as long as the profile allows the sessions:

- `max_concurrent_sessions` (default 64, so the default allows many) bounds live sessions per profile.
  When it is 1, the second client's browser tool call is refused with `profile '<name>' reached
  max_concurrent_sessions (1)`; close the first client's session or raise the setting. A session also
  counts until it expires (`max_session_ttl`) or ends.
- `max_concurrent_sessions = 0` means unlimited and is only valid with `browser_scope = "profile"`.
- `browser_scope = "profile"` shares one browser between the profile's sessions: they see each other's
  pages and events. The first session owns it: when that session ends the browser closes, even if
  others are attached, and the others start their own on their next browser call. While the owner
  lives, later sessions ride on its grant.
- With `browser_scope = "session"` and more than one session, `browser_cdp_port` must be unset (or 0).

The sessions share the profile's rules and granted rules; each has its own `max_operations` budget. The setting is restart-only ([Configuration](configuration.md#policy-reload)).

### Asking before navigating

A site that needs a passkey sign-in or registration normally raises your prompt only once the page
calls WebAuthn, and the agent sees a call that hangs. With the opt-in `--with-access-tool`, the
wrapper adds two tools: `passless_request_access`, with which the agent asks first, and
`passless_list_accounts`, which tells it which accounts it may choose at a site. The profile must list
the action in `pre_request_actions` ([Asking in advance](rules.md#asking-in-advance)).

```bash
passless agent mcp playwright --profile coding --with-access-tool
passless agent mcp --print-config claude-code --with-access-tool    # the entry, with the flag
passless agent mcp install --client claude-code --profile coding --with-access-tool --yes
```

The tool takes `rp_id` (required), `action` (`authenticate`, the default, or `register`), `note`
(at most 200 characters; recorded in the audit log only, never shown to you) and `wait_seconds` (0 to
120, default 30) and, for `authenticate`, `account` (a user name or credential reference from
`passless_list_accounts`, at most 256 characters; [Choosing an account](rules.md#choosing-an-account)).
Its result is one text item holding the status object of the CLI's `--json`: `state`
(`approved`, `pending`, `denied`, `already_allowed`, ...), `rp_id`, `action`, `expires_in_secs`,
`retry_after_secs` and `message`. Every state is a normal result (`isError` false); `isError` is true
only for a malformed call (the text is a `ProtocolError`) or a broken link to the daemon. `pending`
means call again later with the same arguments. Approval does not sign in: the agent navigates and uses
the site's normal WebAuthn flow afterwards. A `register` approval is valid once, for 10 minutes, in this
browser only, and ends earlier when the wrapper exits, because the wrapper's own principal session owns the browser.

`passless_list_accounts` takes `rp_id` only. Its result is one text item holding
`{"rp_id": ..., "accounts": [{"user_name", "display_name", "credential_ref"}]}`: the passkeys a sign-in
at that site may use under this profile. `user_name` is the name as the prompt shows it (one line, at
most 64 bytes); when two passkeys would show the same name, each carries the start of its reference,
as in `bob (0123456789ab)`, and `account` accepts it as listed. Without `authenticate` in the profile's `pre_request_actions`,
or at a site with no rule or a `deny`, it is an error (`forbidden`) that says nothing about your
passkeys there. An account chosen with `account` applies to
the sign-ins of this wrapper's browser; with `browser_scope = "profile"` the browser is shared and the
last choice for a site wins.

With the flag the wrapper no longer hands its stdio to Playwright MCP but relays it: newline-delimited
JSON-RPC passes in both directions unchanged, except that the first page of `tools/list` gets the extra
tools and a `tools/call` for either is answered by the wrapper. The relay holds no capability or bearer and
asks the daemon through the same principal session that serves discovery. Without the flag nothing
changes: the server inherits the stdio, and `tools/list` and every other message are as before.
chrome-devtools-mcp has neither of these tools; an agent using it, or any agent with a shell, runs
`passless agent request-access` instead (this works in [pipe mode](#pipe-mode) too, from inside the
agent's principal session). While a call waits for you, the wrapper's other requests to the daemon
(starting or restarting the browser) wait behind it.

### Where the agent may sign in

With `--with-site-tools`, `agent mcp playwright` and `agent mcp chrome-devtools` get the tools `passless_list_sites` and `passless_sign_in`. The
[MCP gateway](../../tools/raa-gateway/README.md) starts its sessions with them. The RAA architecture page has a diagram of each,
[of the list](../raa/architecture.md#where-may-i-sign-in) and [of a sign-in](../raa/architecture.md#a-sign-in-with-a-result). On
your own computer it is the same without the container and the gateway, and a rule can ask you.

`passless_list_sites` takes no arguments and answers with one text item:

```json
{
  "sites": [{ "site": "github.com", "sign_in": "allowed" }, { "site": "linear.app", "sign_in": "asks_a_person" }],
  "not_allowed": ["bank.example"],
  "other_sites": "asks_a_person",
  "more_exist": false,
  "note": "You may also sign in at every other site except those in not_allowed, if a person approves it. ..."
}
```

- The answer comes from the rules in force and what you approved. `allowed`: a sign-in asks nobody.
  `asks_a_person`: it waits for your answer to a prompt. In an agents-only daemon there is nobody to ask, so a site with a
  `request` rule is `not_allowed`, unless a person approved it before.
- `other_sites` says what the `*` rule means for all other sites; without one it is `not_allowed`. `localhost` is never part of `*`.
- It says what the rules allow, not where you have a passkey or an account. It names the sites of the caller's own profile
  only, with those in its `deny` rules.
- Everybody who shares a profile sees the sites that were approved for it, whoever's agent asked. Give people who should not see
  that of each other a profile each.
- A long list is cut, the sites in `not_allowed` first. Then `more_exist` is `true` and the note says that a site that is
  missing may have a rule too.

### Signing in with a result

A page that gets no passkey does not say why. `passless_sign_in` opens the page and tells the agent what the daemon did with the
page's request. It takes:

- `site` (required): the domain that the passkey is for, the RP ID, such as `github.com`. It is often the one without `www`. A name
  with other letters than ASCII is given in its `xn--` form;
- `url`: the sign-in page, `https`, on the site or a subdomain. Default: `https://<site>/`. Playwright opens it in the current
  tab, chrome-devtools-mcp in a new one;
- `open`: `false` opens nothing and only waits for the result. Use it after a call without it, for the same site.

The result is one text item with `site`, `state`, a `message` that says what to do, and `reason` for a refusal:

| `state` | Meaning |
| --- | --- |
| `passkey_used` | The daemon signed. The site may still refuse the sign-in, so the agent has to look at the page |
| `policy_denied` | The rules, a limit or a person refused it, for exactly this name. `reason` has the name it has in the [audit log](audit.md), or is `quota_reached`: [the user has written too much into it](audit.md#a-quota-for-each-user) |
| `failed` | Another error. `reason` is `navigation_failed`, a reason of the audit log such as `aborted`, or `internal_failure` for errors without one |
| `waiting_for_approval` | Your answer to a prompt is missing. Call again with `open = false` |
| `in_progress` | The daemon has not finished. Call again with `open = false` |
| `other_site` | There was a request, but for the passkey of another domain. `asked_site` names it if `site` is a subdomain of it |
| `no_passkey_request` | The daemon saw no request for exactly this site that counts. The agent may be signed in already, or has to press a button. It does that with the other tools, then calls again with `open = false` |

- **`site` has to be exact.** `https://www.github.com/` asks for the passkey of `github.com`. With `site = www.github.com` the answer is
  `other_site` with `asked_site = github.com`, and the agent calls again with that. If only `github.com` has a rule, the answer is
  `policy_denied` before a page is opened, and its message says to look for another name in `passless_list_sites`.
- **What does not count as a request:** a repeated one, which gets the first one's outcome, and one that the daemon refused before
  it looked at the rules, for example because the session had ended or too many were running.
- **It is no other way in.** The page asks for the passkey as always, with the same rules, prompts, limits and audit records. The
  tool presses no button.
- **A page cannot forge the result.** Only what the daemon did counts, for exactly this site, in this session's browser, after the
  call with `open`. A page of another site can at most turn `no_passkey_request` into `other_site`. No text of a page is in the
  answer, and no name that a page chose: `asked_site` is always a part of `site`.
- **`other_site` is about the time since the last call with `open`**, or since the last result. If the agent has pressed another
  button since, it can still be about the request before that.
- **Two tabs of the same site are not told apart:** the newest request decides, also one of a subdomain that uses the same passkeys.
  With chrome-devtools-mcp each call opens a new tab, and the old ones stay open until the agent closes them.
- **It can show that there is no passkey for a site.** `reason` is then `credential_not_match` or `allow_credentials_mismatch`. The
  site has to ask for one first, and the rules have to let the agent sign in there: a refusal or a prompt comes before the
  passkeys are read. Each try is in the audit log.
- A site that the rules refuse is not opened. The refusal is recorded as `policy.deny`, like that of a page, with the same limit
  on repeated records. A call with a wrong argument, or refused as `forbidden`, is not recorded.
- **It answers within about 45 seconds:** up to 35 for the page, and 10 for a request. If a person has not decided by then, the answer
  is `waiting_for_approval`, and the next call gets the result. Each result is given once, so the time limit of the MCP client for a
  tool call has to be longer. Many clients wait 60 seconds.
- One call at a time: a second one gets `busy`.
- With `browser_scope = "profile"` it is refused (`forbidden`), because the browser belongs to several sessions.
- An answer of the MCP server over 4 MiB, for example for a page with a huge title, is not inspected. It passes to the client with an
  ID that the client never used, and `passless_sign_in` says `navigation_failed` or what the daemon did.

### Reading signed-in pages

With a Firecrawl server configured, the wrapper adds the `passless_scrape` tool: the agent signs in with
its passkey in the managed browser as usual, then reads pages of that site as clean Markdown.

```toml
[agents.firecrawl]
url = "http://127.0.0.1:3002"
sites = ["example.com"]
```

Restart the MCP client once so that it lists the tool; no flag is needed. The tool takes `url` (`https`)
and `only_main_content` (default true). The wrapper takes the cookies the browser would send to that URL
and passes them to Firecrawl with the request; the result holds the page's URL, title, status and text,
never a cookie.

- **Firecrawl holds a working login while it fetches the page.** Use a server you run and trust. Its
  Playwright service logs request headers, cookies included: filter that log as
  [compose.firecrawl.yaml](../../contrib/raa/compose.firecrawl.yaml) does, or treat it as a secret.
- The request asks for `zeroDataRetention`, so Firecrawl's hosted service refuses it unless your plan
  includes that.
- Sites that keep the login outside cookies (local storage, device-bound sessions) show their sign-in
  page; read those with the browser tools.
- Playwright MCP only: chrome-devtools-mcp has no such tool.
- A local agent in port mode already controls the browser, so `sites` limits what this tool does, not
  what that agent could do. Behind the [MCP gateway](../raa/README.md) it is a real limit.

## chrome-devtools-mcp

```bash
passless agent mcp --print-config claude-code --server chrome-devtools
```

Runs `npx --yes chrome-devtools-mcp --browserUrl <endpoint>`. Unlike the Playwright adapter the
browser starts when the server starts: puppeteer asks for `<browserUrl>/json/version` and cannot send
the bootstrap's bearer header. The server exits when the browser's debugging port stops answering,
and the MCP client restarts it. Unlike the Playwright adapter it does not survive a daemon restart:
it is bound to the browser's own endpoint, which a new daemon replaces. A client that does not restart
MCP servers (opencode) needs a restart after the daemon's. The same `--package`, `--npx` and `--url`
options apply; extra arguments for `chrome-devtools-mcp` go after `--`.

## Playwright library with connectOverCDP

Inside a principal session, ask for the endpoint, then connect:

```bash
passless agent run --profile coding -- /bin/sh -c \
  'export "$(passless agent browser --env --wait)" && exec /usr/bin/node agent.js'
```

```javascript
const { chromium } = require('playwright-core');

const browser = await chromium.connectOverCDP(process.env.PASSLESS_CDP_URL);
const context = browser.contexts()[0];
const page = context.pages()[0] || await context.newPage();
await page.goto('https://github.com/login');
```

`passless agent browser` is idempotent: it starts the browser on the first call and prints the same
endpoint while it runs. `--env` prints `PASSLESS_CDP_URL=http://127.0.0.1:<port>`, `--json` prints an
envelope with the interception state, with no flag it prints the bare URL. `--wait` blocks until the
extension is attached and allowed in incognito; the endpoint is withheld until then, so a printed
endpoint is always an intercepted browser. `--headed` starts a visible browser, `--url` opens a page.
`agent run` takes an absolute command path.

Run from a plain shell, `agent browser` fails with a message that explains this: a browser started
there would close as soon as the command returned.

## browser-use, agent-browser and Stagehand

These tools take the same endpoint. Start them inside a principal session as above.

```python
# browser-use (0.7 or later)
from browser_use import Browser
browser = Browser(cdp_url=os.environ["PASSLESS_CDP_URL"])
```

```bash
# agent-browser
agent-browser --cdp "$PASSLESS_CDP_URL" open https://github.com/login
```

```javascript
// Stagehand (documented, untested): connect to the existing browser instead of launching one
const stagehand = new Stagehand({
  env: "LOCAL",
  localBrowserLaunchOptions: { cdpUrl: process.env.PASSLESS_CDP_URL },
});
```

The browser-use and agent-browser APIs change between releases; the scenarios in
`tests/agent-e2e/scenarios/e2e-38-39-optional-tools.test.js` show the calls the tests make. A tool
that launches its own Chromium instead of attaching defeats Passless and gets no passkeys.

## Pipe mode

With `browser_cdp_expose = "pipe"` (the default) the daemon keeps the browser's CDP pipes: the browser
opens no port, and every CDP message passes the daemon's filter.

`passless agent mcp playwright` and `passless agent mcp chrome-devtools` work as in port mode. The
daemon serves the browser to them through a relay on a loopback port, with a secret URL:

- It serves one client, and only a process of the session that asked for the browser. So the profile
  needs `browser_scope = "session"` (the default).
- While an MCP server drives the browser, `browser-control` is refused.
- What the filter refuses, such as the Passless extension or `chrome:` pages, fails in the MCP server
  with an error and is audited (the first 64 of a browser). That includes `newCDPSession` in code for
  Playwright MCP's `browser_run_code_unsafe`, because the filter allows no second session with the browser
  itself.
- The commands that the filter lets through are not recorded one by one, unlike those of `browser-control`.
- One answer may have at most 64 MiB, which bounds a screenshot, a PDF or a trace. One request may
  have at most 16 MiB, which bounds a file that Playwright uploads to about 12 MB.
- A browser context that the MCP server creates is closed when it disconnects.
- `passless_scrape` reads the cookies through the daemon, with the site list of the daemon's
  configuration and at most about 15 KiB of cookies for a page. Each time is an audit record
  (`browser_cookies.read`, with the site and never a cookie).

To keep the MCP servers away from a profile, set `browser_scope = "profile"` and leave
`browser_cdp_expose` on `pipe`: the daemon refuses them, and agents use `browser-control`. All sessions of
the profile then share one browser, with its sign-ins.

Other tools (the Playwright library, browser-use) cannot attach. Inside a principal session
`passless agent browser` starts the session's browser, waits for interception with `--wait`, and
prints how to drive it (`--json` prints `endpoint: null` and a `control_command`; `--env` fails, there
is nothing to export). The agent then sends each CDP command through the daemon:

```bash
passless agent run --profile coding -- /bin/sh -c '
  passless agent browser --wait --url https://github.com/login
  passless agent browser-control --request "{\"id\":1,\"method\":\"Target.getTargets\"}"'
```

`passless agent request-access` works from the same principal session ([Asking in
advance](rules.md#asking-in-advance)); a `--register` request needs the session that launched the
browser, which is the one that runs `passless agent browser`.

Every command is audited and the daemon's filter keeps the agent away from the Passless extension (its
worker, `chrome-extension:` and `chrome:` URLs): see [Operations](operations.md#driving-a-pipe-mode-browser).
Ordinary page CDP works: navigate (`Page.navigate`), evaluate (`Runtime.evaluate`), and
the page's `navigator.credentials.get()` is signed on the agent path. A passkey login through
`browser-control` is exercised by E2E-52. Use `port` for the other tools, accepting that the agent
then holds an unmediated CDP connection ([Containment](containment.md#cdp-port-mode)).

## Limits

- CDP is full control of the browser session, including every authenticated site in it. Treat a tool
  that holds the endpoint as holding the session ([Containment](containment.md#cdp-port-mode)).
- Passkey autofill (conditional mediation) is unavailable: sites need an explicit sign-in button.
- Chrome rejects a passkey registration (`create()`) from a tab that is not in the foreground. Bring
  the page to the front (Playwright `page.bringToFront()`). If it was not, the daemon may have
  created the credential while the page got `NotAllowedError`; the audit shows it and
  `passless agent-admin credential delete` removes it.
