# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.38.1](https://github.com/pando85/passless/tree/v0.38.1) - 2026-12-31

### Fixed

- pass: Reload the index when an operation only pulled ([24b24f0](https://github.com/pando85/passless/commit/24b24f05d2467bd2a1db6dead0fb3b229ecb6203))
- pass: Index a store again that comes back unchanged ([122ca42](https://github.com/pando85/passless/commit/122ca42b90836104001d574ccb2c48ecbb6ef46a))

### Documentation

- Add the status and roadmap of remote agent access ([0192796](https://github.com/pando85/passless/commit/0192796c0d4b5991b80c6cad5e393d0af3cc5a1b))
- Say what an older version does with new audit records ([7972b6b](https://github.com/pando85/passless/commit/7972b6b5d4b59dd5c2168cc4922b8153c84fe804))

### Build

- deps: Update Rust crate rpassword to v8 ([a1b4e55](https://github.com/pando85/passless/commit/a1b4e5597e15e37fdc759f428106346fa8cf68e3))
- deps: Update Rust crate proc-macro2 to v1.0.112 (#868) ([68c82de](https://github.com/pando85/passless/commit/68c82dea956600f4a5be91b0a9632ffa1e437f02))
- deps: Update Rust crate ureq to v3.6.1 (#869) ([6415c8a](https://github.com/pando85/passless/commit/6415c8ab512685a868bee8dcdadb98e120cba2c0))
- deps: Update Rust crate proc-macro2 to v1.0.113 (#870) ([0b82a4c](https://github.com/pando85/passless/commit/0b82a4cc0998ec583dda916cd247c7c89be1b600))
- deps: Update Rust crate signal-hook to v0.4.7 (#871) ([b2b8e11](https://github.com/pando85/passless/commit/b2b8e11034e62f52bd28e9105105bb18ada4d9ad))
- deps: Update Rust crate thiserror to v2.0.26 (#873) ([ed9983d](https://github.com/pando85/passless/commit/ed9983db65c369168d5b1b55b0d386ff120e138a))
- deps: Update Rust crate syn to v3.0.12 (#872) ([96a4467](https://github.com/pando85/passless/commit/96a4467d36512290525024bf8e29a64f5beb8a5f))
- deps: Update Rust crate tokio to v1.55.1 (#875) ([0f6cc47](https://github.com/pando85/passless/commit/0f6cc472aaf733975a17a686075530e736864947))
- deps: Update Rust crate thiserror to v2.0.27 (#874) ([b4b9fe9](https://github.com/pando85/passless/commit/b4b9fe9d0e61c23a05b3adf51b1ca21b0f497a30))
- deps: Update Rust crate prs-lib to v0.5.10 (#876) ([50554dc](https://github.com/pando85/passless/commit/50554dc47565310cc59ad2fc0d87e6a4ab1642ce))
- deps: Update Rust crate hyper-util to v0.1.23 (#878) ([ff1ad25](https://github.com/pando85/passless/commit/ff1ad252d468992d01077e7c0d9afd5778cfc978))
- deps: Update Rust crate zbus to v6.10.0 (#879) ([4e26598](https://github.com/pando85/passless/commit/4e265987aca3f936457dbb0a942666c08f72c55f))
- deps: Update Rust crate zbus to v6.11.0 (#880) ([0a500a3](https://github.com/pando85/passless/commit/0a500a355e45bd2e96703db4b94e98ac00e0a5c0))
- deps: Update Rust crate zbus to v6.11.1 (#881) ([32049ee](https://github.com/pando85/passless/commit/32049ee9d6886a9385f0642a9c7b653c0bea9bfc))
- deps: Update Rust crate serde_json to v1.0.158 (#883) ([5e9921b](https://github.com/pando85/passless/commit/5e9921bb9480f0b91bc60c6ad85ad35ed55ce268))
- deps: Update Rust crate syn to v3.0.14 (#884) ([b739ff0](https://github.com/pando85/passless/commit/b739ff0b7585a6f05862e2de1af48639c23b2b32))
- deps: Update Rust crate thiserror to v2.0.28 (#885) ([adf03b0](https://github.com/pando85/passless/commit/adf03b0106245dbc10ecc1559ecc173ebe88d64f))

## [v0.38.0](https://github.com/pando85/passless/tree/v0.38.0) - 2026-12-26

Agents can now ask where they may sign in, and learn why a sign-in did not work. If you run remote agent access (RAA) for several users, you can change rules and block users without interrupting the others, limit what each user takes, and turn on alerts. Agent mode, RAA and the sync are still experimental.

### When you upgrade

Nothing in your configuration has to change, except in these cases:

- **The Helm chart, and the RAA image with its own configuration files:** each user now has limits. They can start 20 sessions in a row and then 60 an hour, and write 8 MiB a day into the daemon's audit, about 4000 sign-ins. Whoever is over a limit can start nothing new until some is free again. The audit records of the last 24 hours count already at the first start. A script that opens a session for each call can reach the first limit: let it keep its session. CI jobs with the same `sub`, and everybody who shares a token, count as one user. In the chart, raise the limits with `gateway.maxSessionStartsPerHour` and `audit.userMibPerDay`, or turn them off with 0. With your own configuration files nothing is limited until you set it.
- **The Helm chart with `[agents.limits]` or `[agents.quota]` in `passless.extraConfig`:** yours replaces the whole table of the chart. The chart's own `[agents.limits]` now allows each session 2 sign-ins at the same moment, not 8.
- **The Helm chart with `peers`:** old and new pods run side by side during the upgrade. A pod of 0.37.1 that restarts in that time may not start again, because it doesn't know the new settings. Its sessions end, and the upgrade goes on and replaces it. See [An update that is stuck](https://github.com/pando85/passless/blob/v0.38.0/docs/raa/high-availability.md#an-update-that-is-stuck)
- **raa-gateway without the image:** upgrade `passless` first or together with it. The gateway starts `passless agent mcp` with an option that an older one doesn't know.
- **raa-gateway with your own `[allowlist]`:** add `passless_list_sites` and `passless_sign_in` if your agents should have them. The default lists do.
- **Programs that read the audit of agents:** they must accept two new kinds of records, `browser_lease.relay` and `quota.reached`, and schema version 14 (0.37.1 had 12).
- **Tools that write the daemon's configuration file and reload it:** a profile that is missing in the file now loses its access at once. Before, the daemon refused such a file.

### Added

**For agents**

- Tell an agent where it may sign in, where a person is asked first and where a rule refuses it, with the tool `passless_list_sites`. It says what the rules allow, not where you have a passkey. See [Where the agent may sign in](https://github.com/pando85/passless/blob/v0.38.0/docs/agents/browser-tools.md#where-the-agent-may-sign-in) (#858)
- Open the page of a site and say what became of the sign-in, with the tool `passless_sign_in`: the passkey was used, it was refused and why, a person still has to answer, or the site did not ask for it. The page asks for the passkey as always, with the same rules, prompts and audit. See [Signing in with a result](https://github.com/pando85/passless/blob/v0.38.0/docs/agents/browser-tools.md#signing-in-with-a-result) (#858)
- Both tools are on in RAA. On your own computer, add `--with-site-tools` to `passless agent mcp` (#858)
- Record in the audit when an MCP server gets a browser in pipe mode (#858)

**Changes without a restart**

- Apply new rules by itself when the configuration file changes, with `reload_on_change` in `[agents]`. A file with a mistake changes nothing, and the log says why. See [Policy reload](https://github.com/pando85/passless/blob/v0.38.0/docs/agents/configuration.md#policy-reload) (#862)
- raa-gateway: apply changed users and claim rules without a restart, with `reload_on_change`. Only the sessions of users who lose their access or get another profile end. With `unlock_store`, a user who gets a profile waits until the sessions of the one before have ended. See [Removing a user](https://github.com/pando85/passless/blob/v0.38.0/docs/raa/oidc.md#removing-a-user): deleting somebody from the list is not enough if a rule still matches their token (#862)
- Helm chart: both are on. A `helm upgrade` that changes only rules, or blocks a user with the new `users[].blocked`, replaces no pod, and applies within about two minutes. `passless.reloadRules: false` turns it off. See [Changing the rules](https://github.com/pando85/passless/blob/v0.38.0/charts/passless-raa/README.md#changing-the-rules) (#862)
- End the sessions of all profiles at once with `passless agent-admin principals revoke --all --confirm` (#862)

**Limits for each user**

- Limit how many sessions a user or token starts, with `max_session_starts_per_hour` in raa-gateway. A claim rule can set `max_sessions`, for fewer sessions at a time. See [Sessions](https://github.com/pando85/passless/blob/v0.38.0/tools/raa-gateway/README.md#sessions) (#862)
- Limit what a user writes into the daemon's audit, with `audit_mib_per_day` in `[agents.quota]`, so that nobody can push out the records of the others. `passless agent-admin quota` shows who used how much. See [A quota for each user](https://github.com/pando85/passless/blob/v0.38.0/docs/agents/audit.md#a-quota-for-each-user) (#862)
- Limit what a user's requests write into the audit file of raa-gateway, with `audit_mib_per_day` there. Over it nobody is refused, but the file only has how many there were. See [The audit trail](https://github.com/pando85/passless/blob/v0.38.0/docs/raa/security.md#the-audit-trail) (#862)

**Metrics and alerts**

- Show in the metrics the browsers and their memory, the volume of their profiles, both audits, used-up limits, and whether the last change of the configuration was applied. No label names a user or a site. See [Metrics](https://github.com/pando85/passless/blob/v0.38.0/docs/raa/metrics.md) (#862)
- Helm chart: 19 alerts for the Prometheus operator, and a Grafana dashboard. Both are off by default. See [Alerts and a dashboard](https://github.com/pando85/passless/blob/v0.38.0/docs/raa/metrics.md#alerts-and-a-dashboard) (#862)

### Changed

- End only the sessions and browsers of the profiles that a policy reload changes. Before, any change ended all of them. Revoking a granted rule ends only those of its profile. An agent that uses the MCP server is told that the rules changed and that its pages are gone (#862)
- Refuse to reload a file that the daemon could not start with, whatever part of it is wrong (#862)
- Stop the sync of a profile too with `passless agent-admin profile disable`, until `profile enable` or a restart (#862)
- When the disk is full, delete at most two of the oldest audit files within 24 hours. After that nothing is signed until there is space and the daemon was restarted, and its log says why (#862)

### Fixed

- Use the reloaded `max_session_ttl` for new sessions, and the reloaded settings such as `browser_command` for `passless agent-admin browser launch`. Before, both came from the file of the last start (#862)
- Notice when `max_session_ttl = 3600` is removed from a profile (#862)

### Documentation

- Say what to do when an update of several pods is stuck. `helm rollback` was tried in a cluster. See [An update that is stuck](https://github.com/pando85/passless/blob/v0.38.0/docs/raa/high-availability.md#an-update-that-is-stuck) (#859)
- Add the Security sections of 0.37.0 and 0.37.1 to the changelog (#859)

### Testing

- Try the sync from a user's computer to several pods before each release (#862)
- End every software TPM with its test (#859)

## [v0.37.1](https://github.com/pando85/passless/tree/v0.37.1) - 2026-12-26

This release keeps the daemon responsive when a browser or an agent's program misbehaves. Nothing in your configuration has to change.

### Security

These affect 0.37.0 and older. Update if agents or their browsers run as another user than passless, as in the RAA image and the Helm chart, or if you use `passless agent browser-control`. All of these need a browser or an agent's program that was taken over, or in the first case one that hangs. None of them gives access to a passkey.

- A browser that did not read what it was sent stopped the answers to all agents, with `passless agent browser-control` (#856) ([c6b8df5](https://github.com/pando85/passless/commit/c6b8df55460d0a82438b086e0905ea3ff39a2d10)) ([d88454a](https://github.com/pando85/passless/commit/d88454a7f0657e60fa14491b3d36899575f45820))
- A program of an agent or a browser could block the start of all sessions and browsers, and the end of expired sessions (#856) ([65224ce](https://github.com/pando85/passless/commit/65224cecd4c522f0efe0bde8130b59832051487e)) ([5ae64c6](https://github.com/pando85/passless/commit/5ae64c6a0b1b978035c9b122ba9aeebf9ab84383)) ([9273404](https://github.com/pando85/passless/commit/927340487496fe2570e15c65974d857c0afada89))
- A browser could crash the daemon with very deep directories in its profile, if the daemon may open many files. With a low limit of open files its profile stayed on the disk. Look for `quarantine-*` in the browsers' runtime directory, and delete it while passless does not run (#856) ([8e3240e](https://github.com/pando85/passless/commit/8e3240e5920ee61d04ac553e2526f324429f4a06))
- A browser could take all connections for sign-ins, so that those of other agents failed with `busy`. Each browser user now has a limit of its own (#856) ([a61bb9c](https://github.com/pando85/passless/commit/a61bb9c0530687910ed8812683e33357b1510b82))
- A browser that did not read could delay the stop of the daemon so long that the last audit records were missing (#856) ([d88454a](https://github.com/pando85/passless/commit/d88454a7f0657e60fa14491b3d36899575f45820))

### Changed

- End a browser that no longer reads what the daemon sends it for `passless agent browser-control`. The agent is told, and can start a new one (#856)
- End a program of an agent or a browser that does not start within 30 seconds, or is stopped before. The error says what happened (#856)
- End a browser whose profile has directories nested deeper than 64 levels. The daemon's log says so. Chromium itself needs 7, however deep a website nests its own. See [The space of a browser](https://github.com/pando85/passless/blob/v0.37.1/docs/agents/configuration.md#the-space-of-a-browser) (#856)
- Stop after 30 seconds when the profile of a browser is deleted. What is left is named `removing-…` in the browsers' runtime directory, and is deleted at the next start of the daemon or when a browser finds the volume full (#856)
- Give the browsers of each `browser_user` their own limit of open connections for sign-ins, 48 by default. Before, all browsers shared one (#856)
- Build the RAA image on newer base images (#702) ([a1a09df](https://github.com/pando85/passless/commit/a1a09df6dab4c14f43a74726b7ff74fd9dfb0e13))

### Fixed

- Answer all other agents while one browser hangs that is driven with `passless agent browser-control` (#856)
- Delete the profile of a browser completely also if its directories are nested deeply (#856)
- Write the last audit records also when a browser does not read its answer while the daemon stops (#856)

## [v0.37.0](https://github.com/pando85/passless/tree/v0.37.0) - 2026-12-26

Agents can now use Playwright MCP and chrome-devtools-mcp with a browser that opens no port on your computer. Passless asks you before a passkey is exported, and before the sync sends passkeys to a new place. The audit logs can have a limit. Agent mode, remote agent access (RAA) and the sync are still experimental.

### Before you upgrade

Nothing in your configuration has to change, except in these cases:

- **raa-gateway or the Helm chart with rules for a public identity provider:** they refuse to start or to install if a rule in `[[oidc.rules]]` for gitlab.com, Google, personal Microsoft accounts, HCP Terraform or Buildkite doesn't say whose the token is. Everyone can get tokens there. At gitlab.com, for example, add `job_project_id` together with `pipeline_source = "push"`. For GitHub Actions this was already so, but a `sub` now counts only if it begins with the repository or its owner, such as `repo:octo-org/octo:...`, also in `[[oidc.users]]`. If yours has another format, add `repository_id` to the rule. The error names the claims and shows an example. See [Public issuers](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/oidc.md#public-issuers) ([#842](https://github.com/pando85/passless/pull/842)).
- **Scripts and timers that run `passless client backup`:** they now fail if nobody is there to answer. Passless asks on the desktop before each export, also if you type the PIN. Without a desktop, for example over SSH, an export needs a PIN, and `PASSLESS_INTERACTION_MODE=automatic` for the daemon. See [The question before an export](https://github.com/pando85/passless/blob/v0.37.0/docs/CREDENTIAL_BACKUP.md#the-question-before-an-export) ([#845](https://github.com/pando85/passless/pull/845)).
- **The sync:** after a login at another server, with a new key of the server or with more sites in `[sync]`, nothing is sent until you choose Accept on the desktop. If you sync already, the upgrade itself asks nothing. A machine that never has a desktop needs `PASSLESS_INTERACTION_MODE=automatic`, which sends without asking. If you go back to an older version while the question waits, the sync does not start there until you have answered it in the new one. See [The question on the desktop](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/sync.md#the-question-on-the-desktop) ([#845](https://github.com/pando85/passless/pull/845)).
- **The Helm chart, the RAA image and the compose example:** the audit log of the daemon now takes 512 MiB at most. If yours is larger, its oldest records are deleted at the first start, which then takes longer. To keep them, copy `/data/agent-audit` first, or set `audit.daemonMaxMib: 0` in the chart, or leave `audit_max_mib` out of your `config.toml`. 0.36.0 and older do not start with a log that was shortened: see [Deleting old records](https://github.com/pando85/passless/blob/v0.37.0/docs/agents/audit.md#deleting-old-records) ([#850](https://github.com/pando85/passless/pull/850)).
- **The Helm chart with `peers`:** old and new pods run side by side during the upgrade. A pod of 0.36.0 that restarts in that time may not start again, because it finds the new setting `audit_max_mib`, which it doesn't know. Its sessions end, as with every restart. The upgrade goes on and replaces it, so there is nothing to do ([#850](https://github.com/pando85/passless/pull/850)).
- **Programs that read the audit of agents:** they must accept two new kinds of records, `browser_cookies.read` and `audit.delete`, and schema version 12 (0.36.0 had 9). The log of raa-gateway has the new event `audit_deleted`. See [Other records](https://github.com/pando85/passless/blob/v0.37.0/docs/agents/audit.md#other-records) ([#752](https://github.com/pando85/passless/pull/752)) ([#850](https://github.com/pando85/passless/pull/850)).
- **Agents on your own computer, with a profile that has no `browser_cdp_expose` or has it on `pipe`:** `passless agent mcp` refused such a profile and now works with it. The audit then has only the commands of the MCP server that the daemon refuses, and of these the first 64 of each browser, not each command as with `browser-control`. To keep MCP servers away from a profile, set `browser_scope = "profile"`; all its sessions then share one browser, with its sign-ins. See [Pipe mode](https://github.com/pando85/passless/blob/v0.37.0/docs/agents/browser-tools.md#pipe-mode) ([#752](https://github.com/pando85/passless/pull/752)).

### Security

**raa-gateway 0.31.0 to 0.36.0, and the Helm chart since 0.32.0: strangers could get a profile through a public identity provider** (#842) ([9650e28](https://github.com/pando85/passless/commit/9650e283dfaf4b804dab2c4cec7f2b7d500d9240))

You are affected only if an `[[oidc]]` table (in the chart: `oidc` or `workloadIdentity`) is for one of these providers:

- **GitHub Actions**, with a rule or user that goes only by a `sub` that does not begin with the repository or its owner, such as `environment:production`. Every repository chooses the format of its own `sub`, so others can get the same one. The default format (`repo:...`) was safe, and so was a rule that also names the repository or its owner. In 0.33.0, rules without any such claim were accepted too.
- **gitlab.com, Google, personal Microsoft accounts, HCP Terraform or Buildkite**, with a rule that does not name the owner, such as `ref = "main"` alone.

A stranger whose token matched could use the profile: sign in with its passkeys at the sites that its rules allow. The passkeys themselves were not handed out.

What to do:

1. Before you upgrade, copy `/data/gateway-audit.jsonl*` and `/data/agent-audit`: the new limit can delete old records.
2. Upgrade, and correct the rules that the gateway refuses. If you can't upgrade yet, add `repository_id`, or the claim that names you at your provider, to each rule now.
3. Look in the copies for users `oidc:<name>:<sub>` that you don't know. Old lines may already be gone.
4. If you find one, end all sessions at the sites of that profile, look there for changes such as added passkeys, and replace the profile's passkeys.

**Exports (0.15.0 to 0.36.0) and the sync (0.35.0 and 0.36.0): passkeys could leave without a clear question** (#845) ([fa042c0](https://github.com/pando85/passless/commit/fa042c07d3afd45b8e56e5493e2c1ef8332942d9))

The prompt for an export did not say that a passkey leaves Passless, and with a PIN there was no prompt. When the sync got a new server, a new key or more sites, Passless told you, but sent at once. Both now wait for your yes. If you sync, check the server and the sites in `[sync]`: the upgrade does not ask about a place that is already in use. A program that runs as your own user can still get around these questions: run programs that you don't trust as another user.

### Added

- Let MCP servers drive a browser that opens no port. Before, Playwright MCP and chrome-devtools-mcp needed port mode, where any program on the computer that finds the port controls the browser. In pipe mode, the default, only a program of the session that started the browser gets to it, through the daemon, which refuses commands that reach for the Passless extension. Set it up with `passless agent mcp install`. Tools that connect to the browser themselves, such as browser-use, still need port mode. An upload with Playwright may have about 12 MB. See [Pipe mode](https://github.com/pando85/passless/blob/v0.37.0/docs/agents/browser-tools.md#pipe-mode) (#752) ([c6ba0fa](https://github.com/pando85/passless/commit/c6ba0fa893c22771edf0db3a0819440acbd558ec)) (#841) ([23f4d79](https://github.com/pando85/passless/commit/23f4d799f8cd50221a83bbe2c5f3a1fe52d1fa45))
- Ask on the desktop before each export of a passkey. The question names the site, the account and the backup key. See [The question before an export](https://github.com/pando85/passless/blob/v0.37.0/docs/CREDENTIAL_BACKUP.md#the-question-before-an-export) (#845) ([fa042c0](https://github.com/pando85/passless/commit/fa042c07d3afd45b8e56e5493e2c1ef8332942d9))
- Ask on the desktop before the sync sends passkeys to another server, to a new key of the server or from more sites. `passless sync status` says when it waits for your yes, and at each start the log says where your passkeys go. See [The question on the desktop](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/sync.md#the-question-on-the-desktop) (#845) ([fa042c0](https://github.com/pando85/passless/commit/fa042c07d3afd45b8e56e5493e2c1ef8332942d9))
- Limit the size of the agent audit log with `audit_max_mib` in `[agents]`. The daemon then deletes the oldest records and writes down which ones went, from when and whose. Without the setting nothing is deleted. Only logs that you [collect elsewhere](https://github.com/pando85/passless/blob/v0.37.0/docs/agents/audit.md#collected-lines) keep every record. See [Deleting old records](https://github.com/pando85/passless/blob/v0.37.0/docs/agents/audit.md#deleting-old-records) (#850) ([f0c51d2](https://github.com/pando85/passless/commit/f0c51d212a8bcac80e02031da2cda60e289b4b4d))
- Write down in the log of raa-gateway which lines go before its oldest audit file is deleted. See [The audit trail](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/security.md#the-audit-trail) (#850) ([f0c51d2](https://github.com/pando85/passless/commit/f0c51d212a8bcac80e02031da2cda60e289b4b4d))
- Helm chart: set a size for `/data` without `persistence` with `dataSize` (#850) ([f0c51d2](https://github.com/pando85/passless/commit/f0c51d212a8bcac80e02031da2cda60e289b4b4d))
- Warn at the start of raa-gateway of rules that go by something users can often change themselves, such as `email`, and say in its log which rule gave a new session its profile. See [One profile for a group](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/oidc.md#one-profile-for-a-group) (#842) ([9650e28](https://github.com/pando85/passless/commit/9650e283dfaf4b804dab2c4cec7f2b7d500d9240))

### Changed

- Refuse rules of raa-gateway that let in everyone at a public identity provider. See [Public issuers](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/oidc.md#public-issuers) (#842) ([9650e28](https://github.com/pando85/passless/commit/9650e283dfaf4b804dab2c4cec7f2b7d500d9240))
- Ask for the PIN only once in an export (#845) ([fa042c0](https://github.com/pando85/passless/commit/fa042c07d3afd45b8e56e5493e2c1ef8332942d9))
- Accept an answer to a prompt for your own passkeys only from the notification server that shows it, and end the prompt when that server ends. This is hardening: a program that could forge an answer runs in your own session and could replace the notification server too. See [Supported notification servers](https://github.com/pando85/passless/blob/v0.37.0/docs/NOTIFICATIONS.md#supported-notification-servers) (#845) ([fa042c0](https://github.com/pando85/passless/commit/fa042c07d3afd45b8e56e5493e2c1ef8332942d9))
- notify-osd (Ubuntu): show the buttons Accept and Deny in the prompts for your own passkeys. The OK that notify-osd adds to every dialog no longer accepts, and the prompt says so (#845) ([fa042c0](https://github.com/pando85/passless/commit/fa042c07d3afd45b8e56e5493e2c1ef8332942d9))
- mako and quickshell: say at the start of these prompts what a click does: "A click means Accept. To refuse, close this message." (#845) ([fa042c0](https://github.com/pando85/passless/commit/fa042c07d3afd45b8e56e5493e2c1ef8332942d9))

### Fixed

- Close the prompt when the browser cancels its request, because you used another security key or closed the browser's dialog. Before, it stayed and held up all other requests. notify-osd cannot close its dialogs, so there the old one stays on the screen, but it does nothing any more (#837) ([345f491](https://github.com/pando85/passless/commit/345f491e6a628ce64c063890a5e8903b2dba9f60))
- Notice damaged records at the end of the newest audit file in `passless agent-admin audit verify`, and refuse to start with an audit log that ends before the last record that the daemon had confirmed. See [When the daemon refuses its log](https://github.com/pando85/passless/blob/v0.37.0/docs/agents/audit.md#when-the-daemon-refuses-its-log) (#850) ([f0c51d2](https://github.com/pando85/passless/commit/f0c51d212a8bcac80e02031da2cda60e289b4b4d))

### Documentation

- Say plainly what a program that runs as your own user can do. The page of the sync said that such a program can't change the server without a notification. That was wrong since 0.35.0: it can also change the files in which Passless remembers the server. Run programs that you don't trust as another user (#836) ([3adaaa2](https://github.com/pando85/passless/commit/3adaaa281dcd268e2c899585ce380743742e37b3))
- Rewrite the README for new users (#811) ([effba6e](https://github.com/pando85/passless/commit/effba6e0619ff299285fdd497637285879d8eed2))
- Give complete examples for [Keycloak](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/oidc.md#example-keycloak), also with agentgateway in front, and [Kanidm](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/oidc.md#example-kanidm), tried with real servers, and show in a diagram how a token gets its profile (#847)
- Draw the diagrams of the [RAA architecture](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/architecture.md) as pictures that are easier to read (#844) ([929a44a](https://github.com/pando85/passless/commit/929a44ae430918148a6c6da075b033404723e5d0))
- Describe the [browser slots](https://github.com/pando85/passless/blob/v0.37.0/docs/raa/slots.md) that are planned for RAA: a container for each session's browser. The launcher for them is in the code, but nothing uses it yet (#840) ([0007525](https://github.com/pando85/passless/commit/0007525d3d81f9c8384e36a57f811e4adb139df1))

### Testing

- Do not depend on the machine's speed for locks and time-outs, and test a gateway with two identity providers (#847)
- Accept that a container stops before the command that ends it (#838) ([aa01442](https://github.com/pando85/passless/commit/aa01442cb019151fa333821e5815cb4727556446)), and keep the standard input of the test process open (#839) ([d3dfd42](https://github.com/pando85/passless/commit/d3dfd42284c39142d226a3069378bc6ac712a97d))

## [v0.36.0](https://github.com/pando85/passless/tree/v0.36.0) - 2026-12-25

In Kubernetes, several pods can now serve the same users, and an update cuts no session that is in use. Agents whose client speaks the new MCP revision 2026-07-28 are served too. One damaged passkey no longer hides the others of its site. Agent mode, remote agent access (RAA) and the sync are still experimental.

### Before you upgrade

Nothing in your configuration has to change, except in these cases:

- **An MCP gateway in front of raa-gateway that filters tools:** allow `passless_open_browser`. New versions of clients, such as Claude Code and opencode, choose the new MCP revision by themselves, and without this tool their agents can use no other. Set no retry policy on this route: a repeated call could click twice ([#820](https://github.com/pando85/passless/pull/820)).
- **A `config.toml` of your own for the RAA image:** add `browser_profile_mib = 128` to `[agents]`, or each browser may take 512 MiB of `/run/passless`. If you set `max_concurrent_sessions`, make it at least one higher than `max_sessions_per_token`. The Helm chart does both by itself ([#830](https://github.com/pando85/passless/pull/830)) ([#820](https://github.com/pando85/passless/pull/820)).
- **Agents on your own computer:** a managed browser whose profile takes more than 512 MiB is now ended. If your agents use a site that keeps a lot offline, raise `browser_profile_mib` in `[agents]` ([#830](https://github.com/pando85/passless/pull/830)).
- **`--enable-features` in `chromium-flags.conf`** has no effect in managed browsers any more. Put it into the profile's `browser_command` ([#830](https://github.com/pando85/passless/pull/830)).
- **Several gateways that you set up yourself** (`peer_address`): one that stops now lets its sessions finish, for up to 10 minutes. Give its container 45 seconds more than `drain_timeout` before it is killed, or set `drain_timeout = 0` ([#815](https://github.com/pando85/passless/pull/815)).
- **`passless tpm migrate`, if you ran it while Passless was running:** stop Passless and run it once more. A passkey may still be in the old format, although the command said that it was migrated; it is not lost. [How to check](https://github.com/pando85/passless/blob/v0.36.0/docs/TPM_PORTABLE.md#after-a-migration-with-an-older-version) ([#822](https://github.com/pando85/passless/pull/822)).
- **Scripts that read answers or the audit of RAA:** the first browser result of a session has a second text at its end, and the daemon's audit has schema version 9 ([#820](https://github.com/pando85/passless/pull/820)) ([#830](https://github.com/pando85/passless/pull/830)).

The upgrade to 0.36.0 itself still ends the sessions of the Helm chart, as every upgrade did until now.

### Security

These affect 0.35.1 and earlier. No way is known to read a private key or to sign in without a rule.

- End sessions that stop together all at once. Before, their browsers were closed one after the other, which took seconds for each that did not react. Until its turn came, an agent could go on using its browser and signing in where its rules allowed it. Since 0.18.0, and since 0.14.0 for expired sessions of different profiles (#810) ([65f989d](https://github.com/pando85/passless/commit/65f989d4d08929c0bfc8c70825d038c2eef492c3))
- Limit the size of browser messages in `browser-control`. A web page or an agent could make the daemon use so much memory that the system ended it. Since 0.14.0, only with `browser_cdp_expose = "pipe"`, so not in the RAA image or the Helm chart (#810) ([65f989d](https://github.com/pando85/passless/commit/65f989d4d08929c0bfc8c70825d038c2eef492c3))
- `browser-control` could, in rare cases, pass on an event of a protected page that its filter had not checked. Found by reading the code, never seen with a real browser. Since 0.22.0 (#810) ([65f989d](https://github.com/pando85/passless/commit/65f989d4d08929c0bfc8c70825d038c2eef492c3))
- Limit what a browser's profile may take. A website could fill the volume that all browsers share, so that other browsers did not start or ended. In RAA, one user with several sessions can still fill it for a moment (#830) ([d13cddc](https://github.com/pando85/passless/commit/d13cddcc2f23e4a6783aad73f46957d9649bb554))

### Added

- Run several pods for the same users with the Helm chart: `peers.enabled` and `replicaCount`. A pod that is replaced lets its sessions finish while the others take the new ones, and one that is lost takes only its own sessions with it. With `peers`, updates cut no session in use with a single pod too. It needs users of an identity provider, passkeys in Vault and a certificate for the pods. Go from one pod to several in two upgrades: first `peers` with one pod, then more replicas. Without `peers`, nothing changes. See [High availability](https://github.com/pando85/passless/blob/v0.36.0/docs/raa/high-availability.md) (#832)
- Let sessions go on when one of several gateways stops, for `drain_timeout` (600 seconds) at most. A new gateway is ready only when it has reached the others, or has tried for 15 seconds. See [When a pod is replaced](https://github.com/pando85/passless/blob/v0.36.0/docs/raa/architecture.md#when-a-pod-is-replaced) (#815) ([d941d74](https://github.com/pando85/passless/commit/d941d743a531d69c120b291a4aa86a62c37fbf15))
- Serve MCP clients of the revision 2026-07-28, which has no sessions, beside the older ones. Their agents open a browser with the new tool `passless_open_browser` and name it in every call. If a client repeats a call that was carried out but whose answer was lost, it is refused once, so that nothing is clicked twice. See [How an agent names its browser](https://github.com/pando85/passless/blob/v0.36.0/docs/raa/architecture.md#how-an-agent-names-its-browser) (#820) ([e7ff195](https://github.com/pando85/passless/commit/e7ff19572b8204f254d9c88b4b3449956a7026f4))
- Let raa-gateway speak HTTPS with a certificate of its own: `tls_cert` and `tls_key`, or `gateway.tls.existingSecret` in the Helm chart. That protects access tokens and synced passkeys inside a cluster where neither a service mesh nor the network plugin encrypts. A renewed certificate needs no restart. Off by default. See [TLS inside the cluster](https://github.com/pando85/passless/blob/v0.36.0/docs/raa/architecture.md#tls-inside-the-cluster) (#809) ([f23fef7](https://github.com/pando85/passless/commit/f23fef74dca323e825100326d354cc404314a2af))

### Changed

- Limit what the profile of a managed browser may take, with its cache and what websites store: `browser_profile_mib` in `[agents]`, 512 MiB by default, or `passless.browserProfileMib` in the Helm chart, 128 MiB as in the RAA image. One site can store at most half of it. A browser over the limit is ended alone, and its agent is told why (`profile_over_limit`). See [The space of a browser](https://github.com/pando85/passless/blob/v0.36.0/docs/agents/configuration.md#the-space-of-a-browser). In RAA this is not a hard limit of the volume that all browsers share: several that write at full speed can still [fill it for a moment](https://github.com/pando85/passless/blob/v0.36.0/docs/raa/security.md#the-space-of-a-browser) (#830) ([d13cddc](https://github.com/pando85/passless/commit/d13cddcc2f23e4a6783aad73f46957d9649bb554))
- Tell the agent in the first browser result of a session of raa-gateway that an earlier page may be gone (#820) ([e7ff195](https://github.com/pando85/passless/commit/e7ff19572b8204f254d9c88b4b3449956a7026f4))
- Ctrl+C (SIGINT) or a second SIGTERM ends all sessions of raa-gateway at once. Before, open requests got 10 seconds (#815) ([d941d74](https://github.com/pando85/passless/commit/d941d743a531d69c120b291a4aa86a62c37fbf15))
- raa-gateway refuses headers of more than 64 KiB (431; before, about 417 KB were accepted) and a JSON-RPC `id` of more than 1 KiB (400), and ends an MCP browser server that does not answer within 120 seconds of its start (502) (#820) ([e7ff195](https://github.com/pando85/passless/commit/e7ff19572b8204f254d9c88b4b3449956a7026f4)) (#815) ([d941d74](https://github.com/pando85/passless/commit/d941d743a531d69c120b291a4aa86a62c37fbf15))

### Fixed

- Sign in past a passkey that cannot be opened, because it is damaged or encrypted with a key that is gone. It hid the other passkeys of the same site, for agents, in your browser and in `passless client`. If it is the only one, the answer says so instead of "no passkey", and in your browser a notification names the site and how to delete it. A site that excludes such a passkey gets no second one for the account (#808) ([6a46508](https://github.com/pando85/passless/commit/6a46508e2ef9521809dba05ff8dea1ff8eb48686)) (#813) ([5128f4d](https://github.com/pando85/passless/commit/5128f4d25672098d7d68afe79f2fa353a88ca149))
- List the passkeys of all profiles in `passless agent-admin` also when one of them has none, name those that cannot be opened, and let them be deleted (#808) ([6a46508](https://github.com/pando85/passless/commit/6a46508e2ef9521809dba05ff8dea1ff8eb48686))
- Refuse to run `passless tpm migrate` and `passless tpm remove` beside the daemon. A sign-in during the migration could write the old record again, and that passkey did not open in portable mode. `migrate` now reads every passkey back, and ends with an error if one is not portable. A passkey made for the other TPM mode, or perhaps with another recovery seed, is named as such and never deleted (#822) ([ff559d9](https://github.com/pando85/passless/commit/ff559d92feb7c7fd90633e3cd5a8418156ae81fb))
- Keep a passkey deleted at the server if you delete it while the sync is sending it and the connection breaks. The copy could be stored after the deletion, and agents could use it until you confirmed another deletion. With one gateway this was rare (#828) ([63720ed](https://github.com/pando85/passless/commit/63720ed0244945caea805059a3164d8006126771))
- Find the running daemon with `passless sync` also on a busy computer. Sometimes it said that none runs (#823) ([2c2df8d](https://github.com/pando85/passless/commit/2c2df8d67de504f596404deaad604e9d9a53837e))
- Say in the verification prompt what a browser or client asks for: "Sign in", "Register a passkey, sign in" or "Manage and delete passkeys". It said "Credential Management" for all of them (#825) ([c82bb90](https://github.com/pando85/passless/commit/c82bb902c4741ccd6a131d74160b21f8c5ad7e39)) (#829) ([3a9bea8](https://github.com/pando85/passless/commit/3a9bea8e273feb2b9808498113e1c250e22488f1))
- Look up the address of Vault again after 1 second, beside the first lookup, and use the first answer. A lost DNS question now delays a sign-in by 1 second instead of 2 (#812) ([b9c7c33](https://github.com/pando85/passless/commit/b9c7c3370534c0777c882c444cf60515c6084d19))
- Close the browsers of sessions that end together all at once, for example when the rules are reloaded, and refuse a browser lease whose time is over (#810) ([65f989d](https://github.com/pando85/passless/commit/65f989d4d08929c0bfc8c70825d038c2eef492c3))
- Skip messages of the browser over 1 MiB in `browser-control`, with an error for that call only. After a large event about its targets, the agent attaches to them again (#810) ([65f989d](https://github.com/pando85/passless/commit/65f989d4d08929c0bfc8c70825d038c2eef492c3))
- Say `no_space` when a browser cannot start because the volume of the profiles is full, and name `journalctl` in hints for agents only where it exists (#830) ([d13cddc](https://github.com/pando85/passless/commit/d13cddcc2f23e4a6783aad73f46957d9649bb554))
- Depend on `libgcc` instead of `gcc-libs` in the AUR packages, since Arch Linux will remove the latter (#827) ([71e9296](https://github.com/pando85/passless/commit/71e929615fc905005188d1f11630747e011d872a))
- deps: Update curve25519-dalek and libz-sys for RUSTSEC-2026-0620 and RUSTSEC-2026-0544. No way to use them against Passless is known (#833)

### Documentation

- Explain high availability, with diagrams: what an update or a lost node means for agents, how many pods to run and how large, changes in two steps, and what to do about each message (#832)
- Say how to change the encryption key of passkeys in Vault, and when the old one may go (#832)
- Explain the space and memory for the browsers in the README of the Helm chart
- No longer call the `local` storage "for testing" in `--help` and the README: with an encryption key its files are encrypted (#816) ([313e5d7](https://github.com/pando85/passless/commit/313e5d7bc7408697c676938ac38fef45fd4e4cfc))

### Build

- deps: Update soft-fido2 to v0.22.3 (#825) ([c82bb90](https://github.com/pando85/passless/commit/c82bb902c4741ccd6a131d74160b21f8c5ad7e39))

### Testing

- Test several pods before a release: nodes, Vault, the identity provider, DNS and the network fail while agents work (#834)
- Start the fake programs of raa-gateway without "Text file busy" (#817) ([d7b7eb7](https://github.com/pando85/passless/commit/d7b7eb7ee84005c6da84c72ca2763abeaa65cdc2))
- Accept the audit records of a policy reload in either order (#831) ([d649c8b](https://github.com/pando85/passless/commit/d649c8b252a6dee9ea1f7c6997a612e24175278f))

## [v0.35.1](https://github.com/pando85/passless/tree/v0.35.1) - 2026-12-25

### Security

- Ask before the first PIN is set, whatever the settings. While no PIN was set, a program on the same computer with access to the virtual security key could set a PIN of its own without asking you, and then use it in place of your confirmation, for example to sign in or to delete passkeys. Websites could not do this. It applies to 0.9.0 and later. If you never set a PIN, check that none is set: `passless client info` must show `clientPin: false`. If it shows `true`, [remove the PIN](https://github.com/pando85/passless/blob/v0.35.1/docs/PIN.md#forgotten-or-blocked-pin); your passkeys stay (#824)
- Always ask before a reset, which deletes all passkeys and the PIN. With `user_verification_authentication = false` it did not ask, in 0.7.0 and later (#819) ([364a464](https://github.com/pando85/passless/commit/364a464673bac2896e5ab582d878315e56316eee))
- Only `PASSLESS_INTERACTION_MODE=automatic` still answers both questions by itself. Without a desktop, see [how to set a PIN](https://github.com/pando85/passless/blob/v0.35.1/docs/PIN.md)

### Fixed

- Use `user_verification_registration` for registrations and `user_verification_authentication` for sign-ins only. Before, the first had no effect, since 0.2.0, and the second applied to both. With `always_uv = false`, some setups now ask more or less often before a new passkey that is not discoverable, such as an `ed25519-sk` SSH key: with only `user_verification_authentication = false` Passless now asks, and with only `user_verification_registration = false` it no longer does (#819) ([364a464](https://github.com/pando85/passless/commit/364a464673bac2896e5ab582d878315e56316eee))
- Build with Rust 1.93 again, the version of Ubuntu 26.04. 0.35.0 needed 1.95. `make install` now uses the dependency versions of `Cargo.lock` (#821) ([656a8fc](https://github.com/pando85/passless/commit/656a8fc9ec7b448a36b5efc2f1890218b1b14ab8))
- The AUR packages name all the libraries that they link to, among them `tpm2-tss` (#814) ([8f5801d](https://github.com/pando85/passless/commit/8f5801d77a33c9b82772509ad413e8e6fc05e99e))

## [v0.35.0](https://github.com/pando85/passless/tree/v0.35.0) - 2026-12-25

The one-way sync is new: your own Passless can send copies of chosen passkeys to a server, for your agents there. It is experimental, and off until you set it up.

### Before you upgrade

- **Helm chart:** upgrade with your values file (`--values`) or with `--reset-then-reuse-values` (Helm 3.14 or later). `--reuse-values` fails, since the old values lack the new ones ([#801](https://github.com/pando85/passless/pull/801)).
- **Helm chart, DNS:** the pod now asks a DNS server again after 1 second, not after 5. With one DNS server, a lookup gives up after about 4 seconds, not 10. If your DNS is slower than that, change `dnsConfig` ([#805](https://github.com/pando85/passless/pull/805)).
- **Helm chart, memory:** all eight browsers that the chart allows can now run, where six did. If you limit the pod's memory, check the limit: eight sessions take about 4 GiB after two large sites in each, and 6.5 GiB after eight. The example in `values.yaml` is now 8 GiB ([#806](https://github.com/pando85/passless/pull/806)).
- **`raa-gateway` with `[sync]`** (`sync.enabled` in the Helm chart): `/mcp` then refuses static tokens whose profile belongs to one of the users in `users_of`, also to one who never syncs. Without `[sync]`, nothing changes for them ([#794](https://github.com/pando85/passless/pull/794)).
- **Going back to 0.34.0 after you used the sync:** run `passless sync logout --delete-copies` first. See [Limits](https://github.com/pando85/passless/blob/v0.35.0/docs/raa/sync.md#limits).

### Added

- Send the passkeys of the sites in `[sync]` from your own `local` or `pass` store to a server, for your agents there. Each new, renamed or deleted passkey goes out in the background, and nothing comes back. See [Sync](https://github.com/pando85/passless/blob/v0.35.0/docs/raa/sync.md) (#796) ([6b22388](https://github.com/pando85/passless/commit/6b223883d25dd28557fb0034b3105d79d81d3352)) (#797) ([4bcd0a4](https://github.com/pando85/passless/commit/4bcd0a4bcddc7aa128ed1dea0e433782c1f75314))
- Set the sync up and look after it with `passless sync login`, `status`, `now`, `resend` and `logout`. You log in at your identity provider in the browser, or with `--no-browser` from another machine. When that login ends, its page opens once by itself. `open_login_page = false` in `[sync]` turns that off (#797) ([4bcd0a4](https://github.com/pando85/passless/commit/4bcd0a4bcddc7aa128ed1dea0e433782c1f75314))
- Take users' passkeys into the store of their agents, in Vault or in an encrypted `local` store. Each passkey is sealed to a key of the server, and no request returns one. `[agents.vault.sync]` names the role for it in Vault (#793) ([b72226b](https://github.com/pando85/passless/commit/b72226b7b100772bfc68baff292736e963c4827f))
- Take these passkeys over HTTP in raa-gateway, at `/sync/v1`, with `[sync]` in its configuration. They need an access token of their own, which does not open `/mcp`. The metric `raa_gateway_sync_requests_total` counts the requests (#794) ([617a754](https://github.com/pando85/passless/commit/617a754a970ddc45cbe6a65db25007ef3b4143b0))
- Turn the sync on in the Helm chart, with `sync` and `vault.sync` (#801) ([f662d98](https://github.com/pando85/passless/commit/f662d9838f316025cff02e34299bf25c1a53bc68))

### Changed

- The Helm chart sets `dnsConfig` for the pod: a lost DNS question is repeated after 1 second, and the full name of a service is found without trying the search domains first. `dnsConfig: {options: []}` gives the cluster's own settings back (#805) ([38b00ef](https://github.com/pando85/passless/commit/38b00ef549f28b0b5bef528825cf0e508fa05d4c))
- The Helm chart refuses a `shmSize` such as `256m`, which means megabytes to Docker, but less than one byte to Kubernetes. Write `256Mi` (#806) ([619727c](https://github.com/pando85/passless/commit/619727c147cb86bca2aa12a889f2123b1ce9db52))
- raa-gateway checks a site's IPv4 and IPv6 addresses each by their own answer. A site whose DNS server has addresses of one kind, but fails or stays silent for the other, is refused: the server has to say that there are none (#803) ([2957f49](https://github.com/pando85/passless/commit/2957f4999bf2d3059a6d7750a02de76ecacc37ad))
- raa-gateway limits its lookups of sites, to 16 at a time for each user and 128 in all, and refuses a name whose lookup fails only after a second or longer (#799) ([e5311ad](https://github.com/pando85/passless/commit/e5311adfb81d77cb5c49208364e616d21a8c84b5)) (#803) ([2957f49](https://github.com/pando85/passless/commit/2957f4999bf2d3059a6d7750a02de76ecacc37ad))
- The audit has schema version 8, with `sync.put`, `sync.delete` and `sync.refused`, and the daemon's protocol is 1.6 (#793) ([b72226b](https://github.com/pando85/passless/commit/b72226b7b100772bfc68baff292736e963c4827f))
- The log no longer shows the subject of a Vault user or the full ID of a passkey (#793) ([b72226b](https://github.com/pando85/passless/commit/b72226b7b100772bfc68baff292736e963c4827f))
- The daemon waits at most one second for open admin requests when it stops (#793) ([b72226b](https://github.com/pando85/passless/commit/b72226b7b100772bfc68baff292736e963c4827f))

### Fixed

- One lost DNS packet no longer makes a sign-in with a passkey in Vault fail: the daemon asks for Vault's name again after 2 seconds (#798) ([ce80d20](https://github.com/pando85/passless/commit/ce80d206094df71deaad698c28e52c49b61c3f1e))
- One lost DNS packet no longer makes raa-gateway refuse to open a site, nor fail to reach the other gateways or fetch the keys of an identity provider: it asks again after 2 seconds (#799) ([e5311ad](https://github.com/pando85/passless/commit/e5311adfb81d77cb5c49208364e616d21a8c84b5))
- Give the browsers of the Helm chart room for their profiles: `/run/passless` has 128 MiB for each of `gateway.maxSessions`, and at least 1 GiB, or the size in `runSize`. It had 16 MiB, so the seventh browser did not start (#806) ([619727c](https://github.com/pando85/passless/commit/619727c147cb86bca2aa12a889f2123b1ce9db52))
- A sign-in no longer fails if the account name of the passkey changes in Vault at the same moment (#793) ([b72226b](https://github.com/pando85/passless/commit/b72226b7b100772bfc68baff292736e963c4827f))
- Show markup in desktop notifications as text. The name of a site or an account could contain a link or other formatting (#797) ([4bcd0a4](https://github.com/pando85/passless/commit/4bcd0a4bcddc7aa128ed1dea0e433782c1f75314))

### Documentation

- Explain the sync, with diagrams, to [users](https://github.com/pando85/passless/blob/v0.35.0/docs/raa/sync.md) and to [operators](https://github.com/pando85/passless/blob/v0.35.0/docs/raa/sync-server.md): what is sent, deleted and encrypted where, what a compromised server means, and the settings for Kanidm, Keycloak, authentik and Entra ID (#801) ([f662d98](https://github.com/pando85/passless/commit/f662d9838f316025cff02e34299bf25c1a53bc68))
- Say in the TPM guides that swtpm is reached over TCP, since a socket path is ignored (#795) ([11c72f1](https://github.com/pando85/passless/commit/11c72f18bba6a6c06a67cbb92b3d18e1949931ec))

### Build

- deps: Update Rust crate httpdate to v1.0.4 (#800) ([a946f72](https://github.com/pando85/passless/commit/a946f72cfa0a58a5dae126063700d3de53d54c9e))

### Ci

- deps: Update softprops/action-gh-release action to v3.1.1 (#804) ([1ba4561](https://github.com/pando85/passless/commit/1ba45618107f35682eaf1d8b683e1c2f3cb1434e))

### Testing

- Send a synced passkey with the time it was created (#802) ([97eb3f9](https://github.com/pando85/passless/commit/97eb3f9c72b94e8c5b1c6119eb549ef59b7570aa))

## [v0.34.0](https://github.com/pando85/passless/tree/v0.34.0) - 2026-12-24

### Breaking changes

Read these before you upgrade. Who uses none of them needs no change.

- **TPM backend without `portable`**, also as `storage.tpm` of an agent profile: 0.33.0 and older versions cannot open passkeys and PIN state that this version writes. This version opens all older files, so the upgrade itself needs nothing. If you may go back, copy the storage directory (default: `~/.local/share/passless/tpm`) before the upgrade. See [Going back to an older version](https://github.com/pando85/passless/blob/v0.34.0/docs/TPM_PORTABLE.md#going-back-to-an-older-version) ([#780](https://github.com/pando85/passless/pull/780)).
- **`raa-gateway` with claim rules** (`[[oidc.rules]]`, `oidc.rules` in the Helm chart) does not start in two cases ([#769](https://github.com/pando85/passless/pull/769)):
  - `audiences` has the issuer itself or the Kubernetes API (`https://kubernetes.default.svc`). Put a name of this server there, such as `https://raa.example.org/mcp`, and let the clients ask for tokens with that audience.
  - The issuer is GitHub Actions, and a rule has none of the claims `repository_id`, `repository_owner_id`, `repository`, `repository_owner` and `sub`. Add one to each rule, best `repository_id`.
- **Helm chart:** upgrade with your values file (`--values`) or with `--reset-then-reuse-values` (Helm 3.14 or later). `--reuse-values` fails, since the old values lack the new ones ([#769](https://github.com/pando85/passless/pull/769)).

### Changed

- Signature counters follow the clock by default, for all passkeys: a sign-in carries the unix time in seconds, or the stored counter plus one if that is higher. Copies of a passkey on several machines can then all sign in at sites that check the counter. Give the machines the right time, and update all that share passkeys. Sites can no longer notice a cloned passkey by its counter. To count by one as before, set `signature_counter = "increment"` in `[security]`. `constant_signature_counter` works as before. See [Signature counter](https://github.com/pando85/passless/blob/v0.34.0/docs/SIGNATURE_COUNTER.md) (#777) ([f2cbde5](https://github.com/pando85/passless/commit/f2cbde5c44b6667e368291f056c528f3690bb69a))
- After three wrong PINs in a row, Passless refuses the PIN until it is restarted, as all security keys do, and says so in a notification: `systemctl --user restart passless` (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- `enforcement = "required"` in `[pin]` asks for a PIN that is set in every request, also with `always_uv = false`. For a click there, as before, set `enforcement = "optional"` (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- `min_length` in `[pin]` applies to every new PIN. A shorter one from before goes on working (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- Passless refuses requests while the stored PIN state can't be read. The log and a notification say why (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- `pass` backend: Passless removes `pin_retries.gpg`, the PIN counters that versions before 0.18.0 shared through the store, once it has saved this computer's own, and commits that with `git_sync`. Update all computers that share the store (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- `/readyz` of raa-gateway needs the signing keys of one identity provider, no longer of all, and each provider has its own places for requests that wait for its keys: one that is down does not keep out the users of another. The log names those that do not answer (#769) ([30097ca](https://github.com/pando85/passless/commit/30097ca0bd761faa275be1addd09ef0cedc9d84c))
- The Helm chart refuses an `oidc.name` and an `oidc.jwksUrl` with which raa-gateway would not start (#769) ([30097ca](https://github.com/pando85/passless/commit/30097ca0bd761faa275be1addd09ef0cedc9d84c))

### Added

- Generate the keys of passkeys inside the TPM so that they never leave it, with `device_bound` in `[tpm]`. There is no backup of them. See [Device-bound TPM keys](https://github.com/pando85/passless/blob/v0.34.0/docs/TPM_DEVICE_BOUND.md) (#774) ([c7de006](https://github.com/pando85/passless/commit/c7de00606af3587e9df5d31e2f307cf799dea70a))
- Let MCP clients of raa-gateway find the identity provider and sign in by themselves, with `resource` in `[[oidc]]`, and `advertised_scopes` for providers such as Entra ID, whose tokens name the scopes differently (#765) ([af96203](https://github.com/pando85/passless/commit/af96203baff6f257d22d197b5e6a913370385459))
- Accept only access tokens that are for this gateway alone, with `sole_audience` in `[[oidc]]` (#765) ([af96203](https://github.com/pando85/passless/commit/af96203baff6f257d22d197b5e6a913370385459))
- Let pods and CI jobs connect to raa-gateway with the short-lived token of their Kubernetes cluster or of GitHub Actions, without a stored secret: `workloadIdentity` in the Helm chart, or one more `[[oidc]]` table with claim rules (#769) ([30097ca](https://github.com/pando85/passless/commit/30097ca0bd761faa275be1addd09ef0cedc9d84c))
- Block single users of a provider in the Helm chart, with `oidc.blocked` and `blocked` of each `workloadIdentity` (#769) ([30097ca](https://github.com/pando85/passless/commit/30097ca0bd761faa275be1addd09ef0cedc9d84c))

### Fixed

- Count PIN attempts as CTAP 2.1 describes (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- Write the PIN state atomically (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- Follow the stored PIN state while Passless runs, for example when Git brings in a new PIN from another computer (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- Say why a PIN was refused, and what to do, in `passless client` (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- `pass` backend: Save passkeys and the PIN state also in a store whose folders other users can read, as after a `git clone`, since the entries are encrypted. Folders that others can write to are still refused, and the notification says how to fix that (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- Open passkeys and PIN state of the TPM backend also while the TPM is in dictionary-attack lockout, for example after too many wrong PINs for disk encryption, and faster. Files of older versions change when they are next written. Portable mode is unchanged (#780) ([c00443e](https://github.com/pando85/passless/commit/c00443e7d838d1bed6de8256e23fa02b93e4c5e1))
- Open passkeys again that the TPM backend of 0.13.0 stored (#780) ([c00443e](https://github.com/pando85/passless/commit/c00443e7d838d1bed6de8256e23fa02b93e4c5e1))
- Keep the passkey when `passless client restore --replace` cannot store the one from the backup, and refuse a backup for another site under the same credential ID (#778) ([9ba5b21](https://github.com/pando85/passless/commit/9ba5b21ad7c53bc4190252c7225e860b2235fed4))
- Show in the registration of a passkey by an agent that it can be backed up, as its sign-ins do, when `enable_credential_backup` is on. Some sites refuse the sign-ins otherwise. Agent passkeys from before do not change: if a site refuses one, register a new one there. See [Credential backup](https://github.com/pando85/passless/blob/v0.34.0/docs/CREDENTIAL_BACKUP.md) (#787) ([4824f30](https://github.com/pando85/passless/commit/4824f308a2d2a3ae2b8ea2c270c9cb9108f6835b))
- Install the AUR package `passless-bin` on aarch64 (#782) ([e041517](https://github.com/pando85/passless/commit/e0415173f4e2885c0db2f20d440df3a50a9ec6ca))

### Documentation

- Explain the PIN, its attempts, and what to do when it is forgotten or blocked, in [PIN](https://github.com/pando85/passless/blob/v0.34.0/docs/PIN.md) (#790) ([ecd46b8](https://github.com/pando85/passless/commit/ecd46b8b17866c71f5b71180c9e12d063e4035c4))
- Explain the architecture of remote agent access (#779) ([fc706e1](https://github.com/pando85/passless/commit/fc706e1e75796f23b1fa07322ad154c2143d1894))

### Build

- deps: Update the yanked ecdsa and pin-project-lite (#783) ([d571d78](https://github.com/pando85/passless/commit/d571d78b923fff71acb90551d958ff361c5643fa))
- deps: Update soft-fido2 to v0.22.2 (#791) ([379c6a8](https://github.com/pando85/passless/commit/379c6a88b5056b3b6a66739d1b4807dd147da51b))

### Refactor

- Parse RP IDs with FromStr (#788) ([67bdf06](https://github.com/pando85/passless/commit/67bdf067797d00c5b2ff0edd7cea9f796ba9426d))

### Testing

- Do not depend on the order in raa-gateway's limit and lock tests (#781) ([e843294](https://github.com/pando85/passless/commit/e843294ade5b0c6204bdf1e3a03e500ea6959110))
- Keep the ports of raa-gateway's peer tests reserved (#784) ([2d2ec6f](https://github.com/pando85/passless/commit/2d2ec6f9d49e77d78c165c990fefdc598f24efbe))
- Do not depend on the machine's speed in the Vault counter tests (#785) ([1c1817d](https://github.com/pando85/passless/commit/1c1817dcc241173ea580cd81f28012275b68364d))
- Answer the gateway's .test lookups in the agent E2E setup (#786) ([517f8f7](https://github.com/pando85/passless/commit/517f8f708f01eb20ad904f59e7f01afee8b3d6d1))

### Ci

- Fail when the crates are not published, and build the AUR packages from the released commit (#782) ([e041517](https://github.com/pando85/passless/commit/e0415173f4e2885c0db2f20d440df3a50a9ec6ca))

## [v0.33.0](https://github.com/pando85/passless/tree/v0.33.0) - 2026-12-24

### Breaking changes

These concern the `passless-raa` container, its Helm chart and `raa-gateway`. The desktop authenticator needs no
change.

- `raa-gateway` refuses to open sites on private networks. List those that agents need in `allow_private`
  (`gateway.allowPrivate` in the chart).
- Helm: upgrade with `--values` or `--reset-then-reuse-values`. `--reuse-values` fails, since the chart has new
  required values. If you set `image.tag`, change it too: the readiness probe needs `/readyz` of this version.
- `max_sessions_per_token` is 4 by default, no longer 1. If a profile's `max_concurrent_sessions` is lower, set it to
  that.
- The gateway's audit log is rotated at 50 MiB, and three old files are kept. `audit_max_bytes = 0` turns that off.

### Added

- Keep agents out of private networks in raa-gateway (#729) ([93b541d](https://github.com/pando85/passless/commit/93b541d7beb160f9695f9f750e3fac08c79b4f8f))
- Write the RAA audit to standard output too (#745) ([dbdcb99](https://github.com/pando85/passless/commit/dbdcb99c334bed653245415f50aa555ce9f5b7e9))
- Add /readyz to raa-gateway and use it in the chart (#741) ([f166d7a](https://github.com/pando85/passless/commit/f166d7aff1f51e71304b798923d71291a9bfd675))
- Rotate the gateway's audit log (#747) ([99eaeee](https://github.com/pando85/passless/commit/99eaeeefaf3f9d69ca2bd996191e495e2a286e67))
- Give raa-gateway sessions handles that peers can check (#751) ([2167d6e](https://github.com/pando85/passless/commit/2167d6e53acf7f29c30077cf9a8f213713f3fa93))
- Map claims of access tokens to a shared profile (#763) ([6eaa4d5](https://github.com/pando85/passless/commit/6eaa4d5596eaf46bad3f7981a5ef53629d50b10e))
- Count what raa-gateway does for Prometheus (#757) ([cf57043](https://github.com/pando85/passless/commit/cf570431a7033c5269ecffaed5b030279263c82e))
- Show the daemon's numbers in the metrics of raa-gateway (#759) ([8f280f2](https://github.com/pando85/passless/commit/8f280f2dee02b6d7ae98b434247b29397f4e1756))
- Let raa-gateway serve its peers on a port of their own (#756) ([8fcc989](https://github.com/pando85/passless/commit/8fcc98945ebbfa858d73337d8c060d2576903d5f))
- Forward requests between raa-gateways (#761) ([aec8510](https://github.com/pando85/passless/commit/aec851020cf2554167b45e469ca683c574b1b14f))
- Say between raa-gateways what became of a request (#764) ([ae10f28](https://github.com/pando85/passless/commit/ae10f2854d3b9f9a8e9f7fc88d6842a143da2c5f))
- Give raa-gateway limits for connections, requests and stopping ([#775](https://github.com/pando85/passless/pull/775))

### Fixed

- Keep page cookies on their own host in the Firecrawl overlay (#730) ([35af277](https://github.com/pando85/passless/commit/35af2772a007a6a5ffbb7909ccd96a938de4cea9))
- Allow four sessions per token in the RAA image (#737) ([98f5c95](https://github.com/pando85/passless/commit/98f5c95533958169bcb0bf8b3e185d3b015b353a))
- Bound what refused requests write to the gateway's audit (#734) ([29de7c0](https://github.com/pando85/passless/commit/29de7c052a1f36c86e351ffe269d3b3b43ed8112))
- Keep signature counters right when daemons share a Vault (#739) ([2cccd36](https://github.com/pando85/passless/commit/2cccd364152a7ef4745df4b4d6fdd78f53b4d7cd))
- Refuse more platform addresses in raa-gateway (#744) ([4616751](https://github.com/pando85/passless/commit/4616751d2024c7354c648d66fdfbf107d2f8b955))
- Trust the system's certificates for Vault (#733) ([9b3a813](https://github.com/pando85/passless/commit/9b3a813ac672573cb33ff541e6e6d15a04890478))
- Stop the daemon on SIGTERM as on Ctrl+C (#748) ([6e231e6](https://github.com/pando85/passless/commit/6e231e6c6fcd388b4b505c708c3aa817e7fad5ed))
- Build the AUR package with the bundled libgit2 (#766) ([4542e27](https://github.com/pando85/passless/commit/4542e27a0346d095b0bf7bf736b329f2dd5bfc48))
- Let client commands wait for a prompt that is answered late (#770) ([5a5b9da](https://github.com/pando85/passless/commit/5a5b9dabfc86a4d4cc058062b4040f98980f9db4))
- Keep administrative requests fast with many sessions ([#775](https://github.com/pando85/passless/pull/775))
- Parse URLs in the browser filter ([#775](https://github.com/pando85/passless/pull/775))

### Documentation

- Plan high availability with Vault first in RAA V2 (#728) ([9b003c1](https://github.com/pando85/passless/commit/9b003c19095f8c0adc4d59ebf355e69ab213fb50))
- Design the next MCP revision in RAA V2 (#735) ([e2f63a8](https://github.com/pando85/passless/commit/e2f63a8e12c300d5797b3a2bba73e6d742a2d263))
- Design browser isolation in RAA V2 (#742) ([76f88cf](https://github.com/pando85/passless/commit/76f88cf513dae21adfbb5f7e305e92b8d1596d35))
- Record how MCP clients recover from an ended RAA session (#740) ([92d1afe](https://github.com/pando85/passless/commit/92d1afef6afeda149a72c5ac328f550fb3624b16))
- Close the RAA V1 documentation (#754) ([09dd53b](https://github.com/pando85/passless/commit/09dd53beb980023d098f18357392863aa6f997e4))
- Design users without a restart in RAA V2 (#750) ([8b74d73](https://github.com/pando85/passless/commit/8b74d73a54bcc67d480b307ae86315611cf73681))
- Record the labels that keep the Forkline bot off a pull request (#772) ([8f33126](https://github.com/pando85/passless/commit/8f331266d73372ac675e8f689d2143dd1cb088f3))
- Bring the audit, the daemon's stop and the state of RAA up to date ([#775](https://github.com/pando85/passless/pull/775))

### Build

- deps: Update Rust crate thiserror to v2.0.24 (#732) ([03bb708](https://github.com/pando85/passless/commit/03bb70810c90abc93de8a9828a72a47fd5e293c1))
- deps: Update Rust crate socket2 to v0.6.7 (#755) ([ee379e5](https://github.com/pando85/passless/commit/ee379e55af028422e9ae14342e880d3f6d9d2328))
- deps: Update Rust crate hyper-util to v0.1.22 (#768) ([57554ae](https://github.com/pando85/passless/commit/57554ae1c0212220156cb2822b291c676339366a))
- deps: Update soft-fido2 to v0.22.1 (#773) ([76935e6](https://github.com/pando85/passless/commit/76935e657ddfcce8a21c0b1f5e441a4541d36840))

### Refactor

- Rename the MCP wrapper's session broker to session holder (#746) ([07f97ef](https://github.com/pando85/passless/commit/07f97efaae005d7ef44dfb5824e40eb57e885f65))

### Testing

- Keep the raa-gateway tests off the network (#736) ([babad52](https://github.com/pando85/passless/commit/babad52ccaebe38d6cebecd60b3a396fa2f90e95))
- Run the chart with several users on kind (#743) ([7bcd5b2](https://github.com/pando85/passless/commit/7bcd5b291608555106da74651bcffec75d7de398))
- Wait for the Services in the chart's multi-user test (#762) ([2bea9b4](https://github.com/pando85/passless/commit/2bea9b4aa75e321ae292697d7c5f351a202d12a2))
- Check grants and passless_scrape across two users (#760) ([6880ff8](https://github.com/pando85/passless/commit/6880ff85ee4e9ae73fada8c77d05eaed8d8eef56))
- Say when a browser test cannot open its security key (#767) ([d1da71e](https://github.com/pando85/passless/commit/d1da71e365fe9eaad65234060e4225771c14f95b))
- Seed browser tests without the human device (#771) ([aa5b907](https://github.com/pando85/passless/commit/aa5b907cf4c761c0cdc33970af4ef28832f7552b))
- Let a socket go that another test's process still holds ([#775](https://github.com/pando85/passless/pull/775))
- Keep covered headed browsers drawing in the agent E2E harness ([#775](https://github.com/pando85/passless/pull/775))

### Ci

- Build release images without a shared cache (#731) ([136550f](https://github.com/pando85/passless/commit/136550f699d370252c25dc0c1750f57f5036c132))
- Run the RAA smoke test on arm64 (#738) ([53cc296](https://github.com/pando85/passless/commit/53cc296176dc5869db8a4710abb6b89d1ee6fcc8))
- Cancel runs that a newer push replaced (#758) ([d42169d](https://github.com/pando85/passless/commit/d42169df0c6759dfc829bfa3dc1b5cc55f132c06))

## [v0.32.0](https://github.com/pando85/passless/tree/v0.32.0) - 2026-12-23

### Added

- Let agents read signed-in pages through Firecrawl (#715) ([f05c156](https://github.com/pando85/passless/commit/f05c156e043fb45583433b252c621768fe78da18))
- Add a Helm chart for the RAA container (#723) ([42111b9](https://github.com/pando85/passless/commit/42111b9aeefca063a9807892757625d7e2e86d3f))

### Build

- deps: Update Rust crate thiserror to v2.0.22 (#725) ([6f9d0bc](https://github.com/pando85/passless/commit/6f9d0bc4ad5bd64b35a4fd04c97e7da50718cf20))
- deps: Update Rust crate psl to v2.1.283 (#724) ([afef9be](https://github.com/pando85/passless/commit/afef9befb2b9cbecfe2f52f589ffe5e09c584117))

## [v0.31.0](https://github.com/pando85/passless/tree/v0.31.0) - 2026-12-22

### Breaking changes

- The `passless-raa` container needs `PASSLESS_ENCRYPTION_KEY`, except with `RAA_BACKEND=pass`. Create
  one with `openssl rand -base64 32` and keep a copy apart from the volume: without it the passkeys are
  lost.
- An existing `raa-data` volume must be encrypted once, with the key set and the container stopped:
  `docker compose run --rm --no-deps raa passless crypto encrypt-store`. Back the volume up first
  ([upgrading](https://github.com/pando85/passless/blob/v0.31.0/docs/raa/deploy.md)).

The desktop authenticator is unchanged: encryption is optional there.

### Added

- Let same-user agent profiles have their own storage in agents-only daemons (#714) ([85b2745](https://github.com/pando85/passless/commit/85b27452fe396c1efda4228b0e00859a2cd112b1))
- Accept OIDC access tokens in raa-gateway (#713) ([72ee95f](https://github.com/pando85/passless/commit/72ee95f06df45590f7b30c34ea00eaad17f15aaf))
- Encrypt local stores and their PIN state (#717) ([ec53ee9](https://github.com/pando85/passless/commit/ec53ee9e91ca01ec4bd2171879392335f70d136b))
- Keep each OIDC user's passkeys in Vault (#718) ([11aef64](https://github.com/pando85/passless/commit/11aef64930ade28e89d4485ae226fbdd4cd9ba4e))

### Fixed

- Keep raa-gateway sessions usable for remote clients (#712) ([a7b74bc](https://github.com/pando85/passless/commit/a7b74bc6320d09828821d01191fbbe2937ad637d))
- Let a sign-in proceed while an agent waits for the page (#720) ([251ff19](https://github.com/pando85/passless/commit/251ff19c4a76ac5b7e3115919de77081e4033619))

### Build

- deps: Update Rust crate zbus to v6.8.0 (#705) ([d43a2f8](https://github.com/pando85/passless/commit/d43a2f8cd086a5eefa1fa9e34e43d0d82f6e375e))
- deps: Update Rust crate libc to v0.2.192 (#706) ([86a88b0](https://github.com/pando85/passless/commit/86a88b016af51804089f2371bd224c1cafcee56f))
- deps: Update Rust crate psl to v2.1.282 (#707) ([04cb06e](https://github.com/pando85/passless/commit/04cb06e5a70b1955e0d5ddb1f027c3ec8c8ec118))
- deps: Update Rust crate notify-rust to v4.19.1 (#708) ([1624005](https://github.com/pando85/passless/commit/1624005632983ed8f93fa9971ebb01a5c74e9d0a))
- deps: Update Rust crate tokio to v1.55.0 (#710) ([0eea846](https://github.com/pando85/passless/commit/0eea8464dafb1039e79e1a84f233566445c56b75))
- deps: Update Rust crate git2 to 0.22 (#709) ([8a294fd](https://github.com/pando85/passless/commit/8a294fdeef4ce10f83db63b8d7f6617ed794176f))
- deps: Update Rust crate cipher to v0.5.3 (#711) ([6d4231a](https://github.com/pando85/passless/commit/6d4231a781c68dcba953eaf92605126d983c8e8d))

## [v0.30.1](https://github.com/pando85/passless/tree/v0.30.1) - 2026-12-19

### Fixed

- Record an approved account choice even when the agent stopped waiting (#703) ([c7347e9](https://github.com/pando85/passless/commit/c7347e91f056d68498882748449a4c24d8789aa1))

### Build

- deps: Update RAA base images (#692) ([fb107f0](https://github.com/pando85/passless/commit/fb107f046d9646234a8566c0d9e24a0dcdf5343a))
- deps: Update caddy:2.11.9 Docker digest to ba5419d (#683) ([9158385](https://github.com/pando85/passless/commit/9158385daf45fa2444009b1694bcc249e897d010))
- deps: Update dependency ubuntu to v26 (#679) ([5103699](https://github.com/pando85/passless/commit/51036996ee9c3f42e7d34d08ef6f5076c37c62db))

## [v0.30.0](https://github.com/pando85/passless/tree/v0.30.0) - 2026-12-18

### Added

- Let agents choose the account to sign in as at a site (#699) ([9f04eea](https://github.com/pando85/passless/commit/9f04eea86eb27abe89dcca31ba6cc0784e810d18))

### Fixed

- Report credential folders that block saving new passkeys (#694) ([e6f7efe](https://github.com/pando85/passless/commit/e6f7efe1a148afe04f616b51e9beef0d2a1a69e9))
- Send CTAPHID keepalive while processing requests (#697) ([4d0c2f0](https://github.com/pando85/passless/commit/4d0c2f08e6652318f24f93d5e3095093e351fb3d))

### Build

- deps: Update Rust crate psl to v2.1.279 (#689) ([2707832](https://github.com/pando85/passless/commit/270783204507f370647eae437e7bc3f37a5629c4))
- deps: Update dependency @simplewebauthn/server to v14.2.1 (#690) ([584baa0](https://github.com/pando85/passless/commit/584baa0b6bdf3f59f5732061ff5c76649b6e0472))
- deps: Update Rust crate psl to v2.1.280 (#691) ([c27cbda](https://github.com/pando85/passless/commit/c27cbda087ce8651bfe8d79b32a6b5f7d8ffd8ff))
- deps: Update dependency @playwright/mcp to v0.0.88 (#693) ([6d5606c](https://github.com/pando85/passless/commit/6d5606c1531e3990eb9b3de31572c3fea54b0754))
- deps: Update Rust crate psl to v2.1.281 (#695) ([7e5fa18](https://github.com/pando85/passless/commit/7e5fa18a96db0bfa569d18e63a6f6fbb00fd7326))
- deps: Update dependency chrome-devtools-mcp to v1.17.0 (#696) ([5c331f0](https://github.com/pando85/passless/commit/5c331f00f1a5fc2ba6dfc5e1dfeb79ae01bf596a))
- deps: Update Rust crate zbus to v6.7.0 (#698) ([959b76a](https://github.com/pando85/passless/commit/959b76adcf3ddf761eb8a9480ee94b0c4cdedb87))

## [v0.29.0](https://github.com/pando85/passless/tree/v0.29.0) - 2026-12-14

### Added

- pass: Support externally managed password store availability (#687) ([e584927](https://github.com/pando85/passless/commit/e584927b0121dacb5b71324fab7838fe72834867))
- Add read-only crypto audit with security recommendations (#666) ([d63c180](https://github.com/pando85/passless/commit/d63c18028dc1940f300e2377b4e9ee37183d62ad))
- Add raa-gateway for remote MCP access ([a3d316f](https://github.com/pando85/passless/commit/a3d316f71659b2b10684a06fe42447faca0d4d5a))
- Add agents-only daemon mode ([eae88e1](https://github.com/pando85/passless/commit/eae88e15665d1deb89c8ec47068c9b6d0f3fd1a9))
- Add RAA proof of concept container ([eed3c3e](https://github.com/pando85/passless/commit/eed3c3ec9c3c3c7d0b89664a9f8bd9e69a53b86c))
- Remote agent authenticator V1 (#677) ([3ce5203](https://github.com/pando85/passless/commit/3ce5203eb749eacd9670404a85fe34a0bf6acec0))

### Fixed

- Log the bound address of raa-gateway serve ([c968b41](https://github.com/pando85/passless/commit/c968b411dddc2edcfeda14ebcf7fde902cbc442d))

### Documentation

- Propose remote agent authentication and session delegation roadmap ([5fa8ed4](https://github.com/pando85/passless/commit/5fa8ed48ae363db00ec8bf7e1279d85c231339a4))
- Narrow RAA roadmap to remote passkey MVP ([d1ea555](https://github.com/pando85/passless/commit/d1ea555f3add3ef0cb702cacc626a59ed9e22076))
- Add RAA proof of concept plan ([921bf34](https://github.com/pando85/passless/commit/921bf34323a462c50d81c37964d6be77acc49249))
- Record RAA proof of concept status ([5514f8d](https://github.com/pando85/passless/commit/5514f8d43a2e531852acb08570e25aea9e33049e))

### Build

- deps: Update dependency ubuntu to v26 (#665) ([b424c4f](https://github.com/pando85/passless/commit/b424c4facd54d89703d460803c144118f681ddf1))
- deps: Update Rust crate serde_json to v1.0.157 (#667) ([ae4a1ef](https://github.com/pando85/passless/commit/ae4a1efd623bd855e0310c8a8f1d42a55f594ca7))
- deps: Update Rust crate psl to v2.1.274 (#668) ([b2aa7f7](https://github.com/pando85/passless/commit/b2aa7f77a042ef9aa8b0a5eaece20082fcbe0926))
- deps: Update Rust crate psl to v2.1.275 (#669) ([443a1c3](https://github.com/pando85/passless/commit/443a1c36eac9f7989c3fd28fc2a83fc638da7de1))
- deps: Update Rust crate serde to v1.0.230 (#670) ([5509683](https://github.com/pando85/passless/commit/5509683932efc42c981d86035f4864198fe7dbc0))
- deps: Update dependency @simplewebauthn/server to v14.2.0 (#671) ([403f3d4](https://github.com/pando85/passless/commit/403f3d434cd49dbe0cabd407746fc4ddb14ce377))
- deps: Update Rust crate env_logger to v0.11.13 (#672) ([881a159](https://github.com/pando85/passless/commit/881a159e635233e66dd12da3829d85d851be59a9))
- deps: Update Rust crate psl to v2.1.276 (#674) ([9ba1ada](https://github.com/pando85/passless/commit/9ba1ada4f50344da80b480825848e4d397de99b1))
- deps: Update dependency @playwright/mcp to v0.0.86 (#676) ([e2c12b0](https://github.com/pando85/passless/commit/e2c12b011e5463fa27d7a42edb3d99fb743f1c3d))
- deps: Update Node.js to v26 (#678) ([8e7a7a6](https://github.com/pando85/passless/commit/8e7a7a6ed6847a4788e248e74ed3bbb272e32c04))
- deps: Update dependency @playwright/mcp to v0.0.87 (#682) ([c549f0b](https://github.com/pando85/passless/commit/c549f0b3f1637f635eeceb51c81f0890f87f8de4))
- deps: Update Rust crate tokio to v1.54.2 (#684) ([b35feb6](https://github.com/pando85/passless/commit/b35feb6680a33aa48aa6bf3cddc1d141d287d2e7))
- deps: Update Rust crate psl to v2.1.277 (#685) ([39b31be](https://github.com/pando85/passless/commit/39b31be07afafd5d35c1d81987eea61f4992267c))
- deps: Update Node.js to v26 (#680) ([090fe16](https://github.com/pando85/passless/commit/090fe16c2d15a3bc7bb1a831369731ba3823cc1a))
- deps: Update Rust crate psl to v2.1.278 (#686) ([695e5c8](https://github.com/pando85/passless/commit/695e5c8cf7340dd852d8af0fc891e1a7b34cec21))

### Testing

- Add raa-gateway agent E2E scenarios ([512dc24](https://github.com/pando85/passless/commit/512dc2410a3d4ecac005bb0767550c6d5e6d27ef))
- Add RAA container end-to-end smoke test ([566001a](https://github.com/pando85/passless/commit/566001a977684394530f59e7740d24182e4e731b))

## [v0.28.0](https://github.com/pando85/passless/tree/v0.28.0) - 2026-12-06

### Added

- Opt-in ES384 and ESP384 software passkeys (P-384) using soft-fido2 v0.21.0.
- Experimental ML-DSA-44 and ML-DSA-65 software passkeys. Requires a build with
  `experimental-ml-dsa` and explicit `[security] enable_ml_dsa = true`.
  P-384 requires `enable_p384 = true`. New algorithm selection respects RP
  preference order; legacy ES256 and Ed25519 remain available.
- Versioned credential persistence and encrypted backup/restore for new software
  key formats, with regression coverage for both pass decryption backends.

### Fixed

- Preserve software key format versions during credential serialization and
  reject unsupported algorithm/format combinations during backup import.
- Remove routine credential identifiers and relying-party paths from selected
  authenticator and storage diagnostics.

### Security and compatibility

- ML-DSA remains experimental. Browser/RP interoperability for the new
  algorithms and independent security review remain production-use gates.
- Existing credentials are not automatically migrated or revoked. Upgrade all
  readers and writers of a shared store before enabling new key formats.
  Keep recovery credentials; do not downgrade a store containing new formats.
- P-384 is classical. OpenPGP storage encryption and PIN/UV key agreement are
  unchanged; RFC 9980 write interoperability remains blocked. No TPM changes.
- This is not a FIDO certification or a claim of end-to-end post-quantum security.

### Build

- Upgrade all four soft-fido2 crates to v0.21.0 and commit the resolved lockfile.

## [v0.27.4](https://github.com/pando85/passless/tree/v0.27.4) - 2026-11-29

### Fixed

- Free expired and closed-lease grants from the concurrent-grant cap (#646) ([2c93007](https://github.com/pando85/passless/commit/2c930074a216b6ebdcc3e0d72be74e5ddef79615))

### Build

- deps: Update Rust crate psl to v2.1.254 (#615) ([2cf702d](https://github.com/pando85/passless/commit/2cf702d5cfd1ade0f86d68e17bb959a3df610818))
- deps: Update Rust crate psl to v2.1.255 (#617) ([fd469b4](https://github.com/pando85/passless/commit/fd469b479391aa02b180840828671b8b75650fda))
- deps: Update Rust crate clap_complete to v4.6.12 (#619) ([495d866](https://github.com/pando85/passless/commit/495d8662ad975c672d589d3c456f31acc6ff74f8))
- deps: Update Rust crate clap to v4.6.8 (#618) ([f650820](https://github.com/pando85/passless/commit/f650820e422e685ea796dd51080e7576ef643046))
- deps: Update Rust crate psl to v2.1.256 (#620) ([1981dd8](https://github.com/pando85/passless/commit/1981dd836b88323860919f64f917bc2138bf5f9a))
- deps: Update Rust crate zeroize to v1.9.2 (#621) ([208c36a](https://github.com/pando85/passless/commit/208c36ab61c4c54696da70b89d19988556f20143))
- deps: Update Rust crate psl to v2.1.257 (#623) ([9551120](https://github.com/pando85/passless/commit/955112052daf81ba5ea05a7b9f715cfbacc896c0))
- deps: Update Rust crate ctrlc to v3.5.3 (#622) ([6e6169f](https://github.com/pando85/passless/commit/6e6169f42f573a037e71a4c7efb5d8e9a5a6352f))
- deps: Update Rust crate psl to v2.1.258 (#624) ([13412ec](https://github.com/pando85/passless/commit/13412eca41ab92767d946a06ef3e9dfe7fcdc8ab))
- deps: Update Rust crate clap to v4.6.9 (#625) ([53d3981](https://github.com/pando85/passless/commit/53d398156416d3097fee5c3992288ebeaaafbb9c))
- deps: Update Rust crate zbus to v6.4.0 (#626) ([55b2353](https://github.com/pando85/passless/commit/55b2353ce05fd2fb2646dec7a43375ee2e6fa6c5))
- deps: Update Rust crate psl to v2.1.259 (#627) ([d49efe2](https://github.com/pando85/passless/commit/d49efe2cc1a0a48442079688170f6c986087334f))
- deps: Update Rust crate nix to 0.32 (#616) ([7963e6d](https://github.com/pando85/passless/commit/7963e6defaaf38d378dc8c620f0477014397b7d1))
- deps: Update Rust crate env_logger to v0.11.12 (#628) ([4b4aa9c](https://github.com/pando85/passless/commit/4b4aa9cf5c44011e9377137a7b6df08f6e4f90c0))
- deps: Update Rust crate url to v2.5.9 (#629) ([3a77f81](https://github.com/pando85/passless/commit/3a77f811841d566776cf41658237e217230c82c0))
- deps: Update Rust crate zbus to v6.5.0 (#630) ([7c5a7db](https://github.com/pando85/passless/commit/7c5a7db24f67c10a3312d0f93077be546f29f43a))
- deps: Update Rust crate toml to v1.2.2 (#631) ([e2e3223](https://github.com/pando85/passless/commit/e2e3223b34cec698af4fe28e9718cb6bf3d188c9))
- deps: Update Rust crate psl to v2.1.260 (#632) ([329fdd0](https://github.com/pando85/passless/commit/329fdd0aa1cdb632c4e43c1fdfc91dbd82a2a416))
- deps: Update Rust crate psl to v2.1.261 (#633) ([078401e](https://github.com/pando85/passless/commit/078401e2fefd0724a9976c70b27adb4401547d62))
- deps: Update Rust crate psl to v2.1.262 (#634) ([2cdbd4f](https://github.com/pando85/passless/commit/2cdbd4f25edd719a5642a6ede2b6bab679bd8258))
- deps: Update Rust crate clap to v4.6.10 (#635) ([fc4bd06](https://github.com/pando85/passless/commit/fc4bd066a52d516909175da1e392c07f5e181b21))
- deps: Update Rust crate toml to v1.2.3 (#636) ([fdf2d7b](https://github.com/pando85/passless/commit/fdf2d7b42dd5075e64619492a1fe5bf982165117))
- deps: Update Rust crate psl to v2.1.263 (#637) ([e4b3cac](https://github.com/pando85/passless/commit/e4b3cac76c09a21fcf86dea36f247faba4f4ca9c))
- deps: Update Rust crate sha2 to v0.11.2 (#638) ([1f6742a](https://github.com/pando85/passless/commit/1f6742a35d0bf5bc2fbb68e6a33655aec0fb44ef))
- deps: Update Rust crate psl to v2.1.264 (#642) ([e90578e](https://github.com/pando85/passless/commit/e90578e9c4ed3807991fed01c77a410ca56dea6a))
- deps: Update Rust crate psl to v2.1.265 (#643) ([033ca33](https://github.com/pando85/passless/commit/033ca336311d0e62ddabaa826ab4b4edf87e829a))
- deps: Update Rust crate psl to v2.1.266 (#644) ([3b202be](https://github.com/pando85/passless/commit/3b202bea85b31238eac0178bffd70acb313aa9ef))
- deps: Update Rust crate psl to v2.1.267 (#645) ([200585b](https://github.com/pando85/passless/commit/200585bd3fc880f79230df6e3a7e7c558688b3d9))

## [v0.27.3](https://github.com/pando85/passless/tree/v0.27.3) - 2026-11-13

### Ci

- aur: Bundle verified source signing key during publishing (#613) ([b147b9e](https://github.com/pando85/passless/commit/b147b9e465d3cb32e7ad6cee290adf56a4ddf99f))

## [v0.27.2](https://github.com/pando85/passless/tree/v0.27.2) - 2026-11-13

### Fixed

- Stop pin policy denials consuming uv retries (#610) ([0060c53](https://github.com/pando85/passless/commit/0060c53c696bd114eae4891372ebd917d0444c1f))

## [v0.27.1](https://github.com/pando85/passless/tree/v0.27.1) - 2026-11-13

### Fixed

- Stop closed or timed-out prompts consuming uv retries (#604) ([aa32f21](https://github.com/pando85/passless/commit/aa32f215cfa20787f0c0844f0b74acb5f71f3e2b))
- Live-test findings (notify-osd dialog close, registration count, JSON origin, no-session error, client UV refusal) (#605) ([89649ac](https://github.com/pando85/passless/commit/89649acf6155f17e0de076cc2a3b881fe7445b0d))

### Build

- deps: Update Rust crate zbus to v6.3.0 (#607) ([5c4c019](https://github.com/pando85/passless/commit/5c4c01907ba6180da034ea207801f53199ace5af))

## [v0.27.0](https://github.com/pando85/passless/tree/v0.27.0) - 2026-11-13

### Added

- Let agents ask for access in advance with request-access and an opt-in MCP tool (#600) ([806ec80](https://github.com/pando85/passless/commit/806ec806e2ce43a0b6fa704b06558edcbb49a17c))

## [v0.26.0](https://github.com/pando85/passless/tree/v0.26.0) - 2026-11-13

### Added

- Let agents register at unlisted sites and keep pins alongside the wildcard (#598) ([136bc47](https://github.com/pando85/passless/commit/136bc47f3e620bdfbdcc4afbcad937fa529fe532))

## [v0.25.0](https://github.com/pando85/passless/tree/v0.25.0) - 2026-11-13

### Added

- Add client set-cred-protect to change stored credProtect levels (#590) ([e5f3ddb](https://github.com/pando85/passless/commit/e5f3ddbe8ca73c2add12fa8217536aaca505f27f))

### Fixed

- Retry GetAssertion with UV for credProtect-protected SSH credentials (#589) ([9c5178e](https://github.com/pando85/passless/commit/9c5178ed68a3f75a493df00b1cf7eb6a303bfc9f))

### Build

- deps: Update Rust crate clap-serde-derive to v1 (#571) ([c29f7ff](https://github.com/pando85/passless/commit/c29f7ff64583e4ed1d682fcef17f8aabe3892e83))
- deps: Update soft-fido2 to 0.18.0 (#595) ([82165b7](https://github.com/pando85/passless/commit/82165b7835e683dc6d4987c5ed1e7815c0de953e))

### Ci

- Group soft-fido2 crates into one renovate PR (#593) ([ec90afe](https://github.com/pando85/passless/commit/ec90afe7f41088d6e0d14e95633cc13683a78a22))

## [v0.24.1](https://github.com/pando85/passless/tree/v0.24.1) - 2026-11-12

### Fixed

- Ship shell completions with Cargo 1.100 build layout (#586) ([7657de5](https://github.com/pando85/passless/commit/7657de50d4eab7ce60f884559572844ef7a5c311))

## [v0.24.0](https://github.com/pando85/passless/tree/v0.24.0) - 2026-11-12

### Added

- Agent mcp install adds entries, config check, doctor shadowing warnings and docs overhaul (#584) ([1cd75c5](https://github.com/pando85/passless/commit/1cd75c5e94a4b0e32523c62609aa8e2fc6e49c30))

## [v0.23.0](https://github.com/pando85/passless/tree/v0.23.0) - 2026-11-12

### Added

- Transparent Playwright MCP integration with agent mcp install and CDP ownership check (#582) ([821b41d](https://github.com/pando85/passless/commit/821b41d82d75a1d0710a6c40203366d9178296b8))

### Build

- deps: Update Rust crate psl to v2.1.251 (#574) ([6565cd4](https://github.com/pando85/passless/commit/6565cd4f44feb10847f6a4fdbb7ff16612d3e096))
- deps: Update Rust crate psl to v2.1.252 (#581) ([c3572ff](https://github.com/pando85/passless/commit/c3572ff1c8ed45f26d6e1700b04aeaf95f19f8c3))

## [v0.22.0](https://github.com/pando85/passless/tree/v0.22.0) - 2026-11-12

### Added

- Add agent delegation with a policy-gated managed browser (ADR 0014) (#579) ([c8e7a0f](https://github.com/pando85/passless/commit/c8e7a0f120582576ae5a496a7f6131d89c86accd))

### Fixed

- security: Prevent unauthenticated UV retry reset when PIN is set (#558) ([d6e52ae](https://github.com/pando85/passless/commit/d6e52aea574289dae0517ccbf421e7df5763d76b))
- Update rsa to 0.10 and remove deprecated pem feature (#568) ([2ad88c8](https://github.com/pando85/passless/commit/2ad88c89bd0ff8e161fb63442a38b88efa88418d))

### Documentation

- Clarify first-run setup for Arch and source installs (#561) ([c5b0496](https://github.com/pando85/passless/commit/c5b0496a5c246a16d0ccb9224d30d91d8fbdb8b3))

### Build

- deps: Update dependency node to v26 (#550) ([0eacb1d](https://github.com/pando85/passless/commit/0eacb1db929c980814d8fa5488c027de1f85eb0b))
- deps: Update Rust crate zbus to v6.2.0 (#551) ([067f87d](https://github.com/pando85/passless/commit/067f87d182e2cd47e26fd992f4ee737577b015df))
- deps: Update Rust crate log to v0.4.35 (#552) ([c7c3c57](https://github.com/pando85/passless/commit/c7c3c57de9ea76e8a1c493d73d55c16b86637cb9))
- deps: Update Rust crate signal-hook to v0.4.6 (#553) ([69c5def](https://github.com/pando85/passless/commit/69c5def29b6df5754675d889ad1e716bea5ae3a6))
- deps: Update Rust crate zbus to v6.2.1 (#554) ([4ffa986](https://github.com/pando85/passless/commit/4ffa9860f41b546f88c3a5c7101ae3cce77d2d0f))
- deps: Update Rust crate psl to v2.1.246 (#555) ([6cb099b](https://github.com/pando85/passless/commit/6cb099b3ba2349894e7391a5ed0636470b9a2e2e))
- deps: Update Rust crate aes to v0.9.4 (#556) ([9412842](https://github.com/pando85/passless/commit/941284296a1d7161a326ba71754ba8713d9609ba))
- deps: Update Rust crate toml to v1.2.0 (#559) ([4dd2cb3](https://github.com/pando85/passless/commit/4dd2cb3a7c2ca8060113a4f7546af4bd7a7721db))
- deps: Update Rust crate psl to v2.1.247 (#562) ([e1512bb](https://github.com/pando85/passless/commit/e1512bbd74594c644dd67ea0af4ea5520fcab073))
- deps: Update Rust crate psl to v2.1.248 (#563) ([6073793](https://github.com/pando85/passless/commit/60737932ba059dad3d10a91dbb63994cb9338dca))
- deps: Update Rust crate toml to v1.2.1 (#564) ([7a8b198](https://github.com/pando85/passless/commit/7a8b198efc7a86b36f3cf35d4aa9340c9e6b0633))
- deps: Update dependency @simplewebauthn/server to v14.1.0 (#565) ([e5fdbf0](https://github.com/pando85/passless/commit/e5fdbf0fe9f31b41691377d14c0d5832ee931af4))
- deps: Update Rust crate notify-rust to v4.19.0 (#566) ([5c2d5b1](https://github.com/pando85/passless/commit/5c2d5b189fd4844ea8c794c27d39369fe62ae2b9))
- deps: Update Rust crate psl to v2.1.249 (#569) ([c0a4496](https://github.com/pando85/passless/commit/c0a449663e530def2d1618d84d842a6c7a6753f3))
- deps: Update Rust crate syn to v3.0.10 (#570) ([277309d](https://github.com/pando85/passless/commit/277309d6df27971fcfe255116594b93db8d7ebb3))
- deps: Update Rust crate psl to v2.1.250 (#572) ([130eaa5](https://github.com/pando85/passless/commit/130eaa5047cc15099945c7618261a8b56fabaed8))
- deps: Update Rust crate rpassword to v7.5.5 (#573) ([04406c1](https://github.com/pando85/passless/commit/04406c1360657b3aa641e2a0e832cd234b3fe63a))

## [v0.21.0](https://github.com/pando85/passless/tree/v0.21.0) - 2026-10-25

### Added

- pass: Configure automatic Git pushing (fixes #547) (#548) ([a5db941](https://github.com/pando85/passless/commit/a5db9412cc5b7dc6c71043928f011ce4b583d1f2))

### Build

- deps: Update Rust crate toml to v1.1.8 (#529) ([4e420e0](https://github.com/pando85/passless/commit/4e420e081c115122ac16bb13824984dc78ba6513))
- deps: Update Rust crate syn to v3.0.7 (#530) ([8806a1d](https://github.com/pando85/passless/commit/8806a1d0c3d8b6f44cf70c8fba7ae0685508ce7d))
- deps: Update Rust crate serde_json to v1.0.152 (#531) ([022b991](https://github.com/pando85/passless/commit/022b991198cb0c27ba4ac390922964b7d2327e50))
- deps: Update Rust crate syn to v3.0.8 (#533) ([59b5e72](https://github.com/pando85/passless/commit/59b5e72824cbb1c116d7f4b6dbaeb96ae49e348b))
- deps: Update Rust crate serde_json to v1.0.154 (#532) ([23e6251](https://github.com/pando85/passless/commit/23e625102464617c0dc1423281b5042ef8202bf9))
- deps: Update Rust crate sha2 to v0.11.1 (#534) ([e889b2e](https://github.com/pando85/passless/commit/e889b2e019643f59524550c840c5944be9ea72e3))
- deps: Update Rust crate syn to v3.0.9 (#535) ([ea5d9bc](https://github.com/pando85/passless/commit/ea5d9bc8d3aaab6f52cdf8e4cb0c6a97f98a2383))
- deps: Update Rust crate tokio to v1.53.3 (#536) ([7ccc061](https://github.com/pando85/passless/commit/7ccc0617050ed1a84f5576f57a3e3d3f0aefc5d0))
- deps: Update Rust crate libc to v0.2.191 (#538) ([aa15d26](https://github.com/pando85/passless/commit/aa15d262991e2b5fc79d81fe80ff84dfe2fbfa34))
- deps: Update Rust crate psl to v2.1.242 (#540) ([37a6925](https://github.com/pando85/passless/commit/37a692551a3692bf5d2352c272b0ef8bfec22994))
- deps: Update Rust crate psl to v2.1.243 (#541) ([4e5dfa5](https://github.com/pando85/passless/commit/4e5dfa54c729ec830e29237b39b5bf4de9e366b7))
- deps: Update Rust crate tokio to v1.54.0 (#542) ([ec36fce](https://github.com/pando85/passless/commit/ec36fce23954f840f49d4128e2c84d5181e5eedf))
- deps: Update Rust crate psl to v2.1.244 (#543) ([9b45e32](https://github.com/pando85/passless/commit/9b45e32955efa2677bc00baea09cbd4bf9ac68c9))
- deps: Update Rust crate tokio to v1.54.1 (#544) ([2ac3239](https://github.com/pando85/passless/commit/2ac3239ad70d98c1c41816b4e5369dd03620ff57))
- deps: Update Rust crate psl to v2.1.245 (#545) ([bc174d1](https://github.com/pando85/passless/commit/bc174d19d126f1e686d73b0e32b8e2a13229057f))
- deps: Update Rust crate zbus to v6 (#537) ([1cd60f5](https://github.com/pando85/passless/commit/1cd60f5f0829758a2e2e0558bcdb054885e0ed7b))
- deps: Update Rust crate zbus to v6.1.0 (#546) ([b5e814f](https://github.com/pando85/passless/commit/b5e814ff39f78680164065f23c21a0cee9b7025f))

## [v0.20.2](https://github.com/pando85/passless/tree/v0.20.2) - 2026-10-08

### Fixed

- pass: Preserve password-store GPG recipient semantics (#525) ([09a0ad2](https://github.com/pando85/passless/commit/09a0ad2853a9091e1003d037e9b9adcd6899bd9f))

### Build

- deps: Update Rust crate signal-hook to v0.4.5 (#518) ([1b171eb](https://github.com/pando85/passless/commit/1b171ebf9fe22f2f6dfecf79f482b6aa3d6f8e91))
- deps: Update Rust crate zeroize to v1.9.1 (#520) ([86d000b](https://github.com/pando85/passless/commit/86d000b2bf6fbe70d907e4819ce8ebde4901ac02))
- deps: Update Rust crate psl to v2.1.240 (#521) ([5ccd03f](https://github.com/pando85/passless/commit/5ccd03f2a49b11dcb86e527a34dac4b7f30a647e))
- deps: Update Rust crate notify-rust to v4.18.2 (#523) ([be5970b](https://github.com/pando85/passless/commit/be5970b5191a688936d2546de4e6ccdaaf94bab6))
- deps: Update Rust crate psl to v2.1.241 (#526) ([b1c52f4](https://github.com/pando85/passless/commit/b1c52f494e557ea2393feb096b417c1b15d62aad))
- deps: Update Rust crate toml to v1.1.7 (#527) ([aa98cec](https://github.com/pando85/passless/commit/aa98cecdae8e4454ba8aa1f7113285024f1b167a))

## [v0.20.1](https://github.com/pando85/passless/tree/v0.20.1) - 2026-10-03

### Fixed

- Advertise plat false for the USB HID authenticator (#514) ([4fdc09d](https://github.com/pando85/passless/commit/4fdc09d724877d0f39260413b803d7e5c4dc5a9c))

### Build

- deps: Update Rust crate psl to v2.1.237 (#507) ([05d0a74](https://github.com/pando85/passless/commit/05d0a74e4fc1031218c25ec43e6cec377e588a82))
- deps: Update Rust crate thiserror to v2.0.21 (#508) ([2ac669d](https://github.com/pando85/passless/commit/2ac669de802068065178176478199a638d1e991c))
- deps: Update Rust crate psl to v2.1.238 (#509) ([b887f2f](https://github.com/pando85/passless/commit/b887f2fba98f5e085a0dcbfdb606f40d93ea14ff))
- deps: Update dependency @simplewebauthn/server to v14.0.3 (#510) ([f665b4e](https://github.com/pando85/passless/commit/f665b4e6763fd07c94deb0e9d31089f96a11c83c))
- deps: Update Rust crate notify-rust to v4.18.1 (#511) ([6ca1347](https://github.com/pando85/passless/commit/6ca13471f9a0c374e97bf6893e61436bf11844b3))
- deps: Update Rust crate libc to v0.2.190 (#512) ([4b0a927](https://github.com/pando85/passless/commit/4b0a9272e2225e4983c898f855f090c448057064))
- deps: Update Rust crate psl to v2.1.239 (#515) ([0c21244](https://github.com/pando85/passless/commit/0c21244321ee5ad15a6ef1e91cf4503c00110713))
- deps: Update Rust crate tokio to v1.53.2 (#516) ([d99a417](https://github.com/pando85/passless/commit/d99a4174f7879f0f7be40662c724f1d29c742f9d))

## [v0.20.0](https://github.com/pando85/passless/tree/v0.20.0) - 2026-09-23

### Added

- Support explicit automatic interaction mode (#505) ([c6afa10](https://github.com/pando85/passless/commit/c6afa101eaf72ec11d93672528367d3f05f504ff))

### Build

- deps: Update Rust crate psl to v2.1.236 (#504) ([9d36564](https://github.com/pando85/passless/commit/9d36564629e6dc640f5ebcdb53a1492514080b71))
- deps: Update dependency ubuntu to v26 (#496) ([ec9ab8f](https://github.com/pando85/passless/commit/ec9ab8f5a87ff26049d901267cb2dbc3c56c52c3))

## [v0.19.4](https://github.com/pando85/passless/tree/v0.19.4) - 2026-09-22

### Fixed

- packaging: Keep AUR checks host-safe (#502) ([82cf839](https://github.com/pando85/passless/commit/82cf8397ed716f78e870d259f27e5ad03a832305))

## [v0.19.3](https://github.com/pando85/passless/tree/v0.19.3) - 2026-09-21

### Fixed

- pass: Respect scoped .gpg-id during initialization (#499) ([addb647](https://github.com/pando85/passless/commit/addb647545a8a7aa558967a113a688d99a93019a))

### Build

- deps: Update Rust crate psl to v2.1.231 (#483) ([b823964](https://github.com/pando85/passless/commit/b82396452609094a8536b4aa8ca351df1537c832))
- deps: Update Rust crate dirs to v7 (#478) ([db07ee1](https://github.com/pando85/passless/commit/db07ee1a47a1c2b35970ee6796dc0ba73a2a5d54))
- deps: Update Rust crate prs-lib to v0.5.8 (#485) ([c9a483c](https://github.com/pando85/passless/commit/c9a483cc8343599e981bb06c357c4abc50183caa))
- deps: Update Rust crate psl to v2.1.232 (#486) ([10c1281](https://github.com/pando85/passless/commit/10c1281918d10ab64ed2e9b90903952d2fbf15bc))
- deps: Update Rust crate toml to v1.1.6 (#487) ([b1f36f6](https://github.com/pando85/passless/commit/b1f36f66d979709b21a80fd7f1755d7a4678d648))
- deps: Update dependency @simplewebauthn/server to v14.0.2 (#488) ([88bb0d7](https://github.com/pando85/passless/commit/88bb0d70816417e4c2455d0d5786897a4ff305d0))
- deps: Update Rust crate clap to v4.6.7 (#489) ([5624f27](https://github.com/pando85/passless/commit/5624f277361fc947b94b58c052274fe4c9e55a76))
- deps: Update Rust crate clap_complete to v4.6.10 (#490) ([f833181](https://github.com/pando85/passless/commit/f833181d8b067891c3a33af4c8d1f170b9f9c7a8))
- deps: Update Rust crate prs-lib to v0.5.9 (#492) ([a42e09e](https://github.com/pando85/passless/commit/a42e09eb7bf5707bc065a4f2cd1ff488c98105df))
- deps: Update Rust crate clap_complete to v4.6.11 (#493) ([1678f33](https://github.com/pando85/passless/commit/1678f333e1aaf2b2d364fc1414d766aa019be0fc))
- deps: Update Rust crate syn to v3.0.6 (#494) ([317dc5f](https://github.com/pando85/passless/commit/317dc5f9b3ee511a4908b0080fe9cbceb25a2887))
- deps: Update Rust crate psl to v2.1.233 (#495) ([b4277ad](https://github.com/pando85/passless/commit/b4277adf93db56c83d1fab50c136cc8874200a42))
- deps: Update Rust crate psl to v2.1.234 (#497) ([79aedbe](https://github.com/pando85/passless/commit/79aedbe8a7aad86586fa6cf21e9ea1fac21a870b))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.27.0 (#498) ([0b4000a](https://github.com/pando85/passless/commit/0b4000a6bfd6fd3c3b65c05eaf04ef70d18d24d9))
- deps: Update Rust crate psl to v2.1.235 (#500) ([50a4455](https://github.com/pando85/passless/commit/50a445537fe948851406d11908a14c0b35b67f1b))

## [v0.19.2](https://github.com/pando85/passless/tree/v0.19.2) - 2026-09-06

### Fixed

- Handle Option::None in ConfigDoc macro to produce valid TOML (#481) ([6e9af6e](https://github.com/pando85/passless/commit/6e9af6ef010bf7572a2cd7a7482300bf5d33116d))

### Build

- deps: Update Rust crate psl to v2.1.228 (#474) ([aa6726d](https://github.com/pando85/passless/commit/aa6726df900a0632d77c438cb08d4ff148a354e0))
- deps: Update Rust crate syn to v3.0.5 (#475) ([8983870](https://github.com/pando85/passless/commit/89838701e9df03c876c42c8c7daf66a0c8e7162c))
- deps: Update dependency @simplewebauthn/server to v14.0.1 (#476) ([2fdbf97](https://github.com/pando85/passless/commit/2fdbf979ac6844321388dab7a3336ddf8bb3736f))
- deps: Update Rust crate psl to v2.1.229 (#477) ([c814aa7](https://github.com/pando85/passless/commit/c814aa7ae9d7e66d4b7a409abfc71f6122bd4b03))
- deps: Update Rust crate psl to v2.1.230 (#479) ([f6f8996](https://github.com/pando85/passless/commit/f6f899679d6432ff58cc20662f36848f46d8c75f))

## [v0.19.1](https://github.com/pando85/passless/tree/v0.19.1) - 2026-09-02

### Fixed

- Preserve existing install targets ([15de858](https://github.com/pando85/passless/commit/15de858c2de3fb46ca7222bb58e521353681209c))
- Add ci to allowed commitlint types ([824f531](https://github.com/pando85/passless/commit/824f53186fd6ccea0423b2345eeb94a052050fb3))
- Exclude fuzz targets from shebang executable check ([7046326](https://github.com/pando85/passless/commit/7046326f7fea3ed938fa502b74c0da304a123fa6))
- Make pass Git SSH agent socket explicit (#469) ([767c4d2](https://github.com/pando85/passless/commit/767c4d21523f026f1ffc64910d85bc5c885c1bd7))

### Documentation

- agent: Document protocol fuzzing ([d74dd1a](https://github.com/pando85/passless/commit/d74dd1a7b74d533d76f1a1566271b13f459edc6c))
- agent: Record daemon hardening baseline ([02d6a15](https://github.com/pando85/passless/commit/02d6a156607e6047600a2d7d83ea435efffd7928))
- Surface experimental agent authentication ([44ab89e](https://github.com/pando85/passless/commit/44ab89ec3e8a242d341dec08690b9bf3a871ddfe))
- Record credentialsd integration direction ([1bc81fe](https://github.com/pando85/passless/commit/1bc81fe2aea3b26fd42daa83fe7cb2ffead6e250))

### Build

- deps: Update Rust crate psl to v2.1.227 (#470) ([e58035b](https://github.com/pando85/passless/commit/e58035bed1ad77644349c81eba5743080f53c866))
- deps: Update dependency @simplewebauthn/server to v14 ([e40729d](https://github.com/pando85/passless/commit/e40729dfb1facc1438a21fa3e5f6335e668d12dd))
- deps: Update Rust crate toml to v1.1.5 (#472) ([db47067](https://github.com/pando85/passless/commit/db470675ef2f7509f8b9d93b0ba6d6a978eed1d3))

### Testing

- agent: Add protocol fuzz workspace ([f25eb05](https://github.com/pando85/passless/commit/f25eb0594caeb203ad78209efea94cf286338734))
- agent: Fuzz protocol frame decoding ([6302720](https://github.com/pando85/passless/commit/63027200ff2cef27eef8510d2db9754b58465d41))
- agent: Fuzz request validation ([b7e20c2](https://github.com/pando85/passless/commit/b7e20c2790896cda33f89c410e0455f884623f13))
- agent: Seed protocol fuzz corpus ([0589d65](https://github.com/pando85/passless/commit/0589d652939ea52b0eac53f1f2a0d71bde1ab2ab))
- agent: Seed principal protocol corpus ([4838952](https://github.com/pando85/passless/commit/48389527b1e3363ec6c017d78d9fd036861343b0))
- agent: Seed request-validation corpus ([f724276](https://github.com/pando85/passless/commit/f7242762da49bee9762c51b452d00c9915423908))
- agent: Seed registration-validation corpus ([35de1d5](https://github.com/pando85/passless/commit/35de1d5329a99fb1f827f8fae583717638e107f7))
- agent: Add bounded fuzz smoke target ([26cab8a](https://github.com/pando85/passless/commit/26cab8a04176f87d3a1657041b1d4668c96606f4))

### Chore

- Ignore fuzz build artifacts ([17d00d0](https://github.com/pando85/passless/commit/17d00d09aec64f3b1e53f8c8b91bc30db21bbb19))

### Ci

- agent: Run bounded protocol fuzz smoke ([c8b82b0](https://github.com/pando85/passless/commit/c8b82b0f7c94434db3fd07941c53090815731212))
- Install libudev-dev in agent-fuzz job ([2a5c2e5](https://github.com/pando85/passless/commit/2a5c2e5ac3d3915141903b4fa36ed4bebb204eb4))

### Security

- agent: Add safe root daemon hardening ([6cc5db3](https://github.com/pando85/passless/commit/6cc5db355ff3fb17ccd32b9d727f12875e4d5e1e))

## [v0.19.0](https://github.com/pando85/passless/tree/v0.19.0) - 2026-08-28

### Added

- Allow profile-scoped shared browser with fixed CDP port and unlimited sessions ([b1bcad2](https://github.com/pando85/passless/commit/b1bcad2bf39735d47185bb0d0eb8bdfc33f91fbd))

### Fixed

- pass: Avoid repeated decryption and GPG key prompts (#454) ([a693a4d](https://github.com/pando85/passless/commit/a693a4d787ead3f4168a79b05abe01e3e5bc1d04))
- WebAuthn sign hardening — TOCTOU, Unix socket server, replay dedup, same-user batch (#450) ([d371a21](https://github.com/pando85/passless/commit/d371a21399be5aae483c9c686c464cffb86d4e2b))
- Increase default max_concurrent_sessions to maximum (#451) ([15564a0](https://github.com/pando85/passless/commit/15564a0c227e92b17ac17261c95f49abff2bd834))
- Shared browser correctness and maintainability improvements ([0e6f542](https://github.com/pando85/passless/commit/0e6f542337afefa96b779cd0b7890372b2ca2e92))
- Keep profile-scoped browser alive for playwright MCP ([385bc1a](https://github.com/pando85/passless/commit/385bc1a12a03c39dedd823f8c17f77fbad164289))
- Launch playwright MCP browser lazily on first CDP connection ([9edaf0c](https://github.com/pando85/passless/commit/9edaf0cdf90b6752f73717018b0e81893913876e))

### Build

- deps: Update Rust crate aes to v0.9.3 (#455) ([770dac7](https://github.com/pando85/passless/commit/770dac7d80fd58a4b7e124e8ac57d3748ad2b53e))

## [v0.18.1](https://github.com/pando85/passless/tree/v0.18.1) - 2026-08-26

### Fixed

- agent: Prevent PR_SET_PDEATHSIG from killing principals on thread exit (#447) ([5974081](https://github.com/pando85/passless/commit/597408113f5a736880598a8af817ecab14dfb4c2))
- Avoid repeated pass sync for PIN state (#448) ([b6e9cbd](https://github.com/pando85/passless/commit/b6e9cbdbc13de9cc2685a0c2bd044bcc5bd41db8))

### Build

- deps: Update dependency @simplewebauthn/server to v13.3.3 (#445) ([6b830ae](https://github.com/pando85/passless/commit/6b830aea228c221eb39345de5ac261af95bc2f99))

## [v0.18.0](https://github.com/pando85/passless/tree/v0.18.0) - 2026-08-25

### Added

- agent: Add lazy Playwright MCP browser bootstrap (#428) ([620a0b7](https://github.com/pando85/passless/commit/620a0b756da2c73fb56d6250242198f57de7ac04))
- agent: Isolate browser leases per principal session (#435) ([c1e92e7](https://github.com/pando85/passless/commit/c1e92e735c8e6cab823991df89ad1041b3fbe59e))
- Use systemd-journal-logger when running as systemd service (#437) ([0014c6a](https://github.com/pando85/passless/commit/0014c6ae56175a8d6bf7bb5047294bbe81846e49))

### Fixed

- agent: Handle SIGTERM and detect orphaned sessions (#438) ([005f8ab](https://github.com/pando85/passless/commit/005f8abbead20431a22f199cf898664867b7b2b6))
- logging: Preserve filters with journald (#443) ([a651052](https://github.com/pando85/passless/commit/a6510522759caff1d9265100f3ae760e981125f5))
- pass: Batch Git sync per operation (#434) ([e57a763](https://github.com/pando85/passless/commit/e57a7638b6326c05543867e05f7b67bcb18a2863))
- Complete encrypted credential backup (#426) ([08b88ae](https://github.com/pando85/passless/commit/08b88aeecd811afa16ab8f2304f0117cc9e232d7))

### Build

- deps: Update Rust crate darling to v0.24.1 (#431) ([c11b040](https://github.com/pando85/passless/commit/c11b040c841da137dcb82342c9e86c5e5ea80e35))
- deps: Update Rust crate psl to v2.1.225 (#430) ([eca06a7](https://github.com/pando85/passless/commit/eca06a715686f7392c79a175a0a9c6e7b82c5944))
- deps: Update Rust crate psl to v2.1.226 (#436) ([dc56364](https://github.com/pando85/passless/commit/dc56364c4a82b99c493ae7cd3f38dffaf9bbe8a5))
- deps: Update Rust crate aes-gcm to v0.11.1 (#439) ([b9188e5](https://github.com/pando85/passless/commit/b9188e5d4db6ce10c9859847905b6a2c39a12e46))
- deps: Update Rust crate log to v0.4.34 (#440) ([3be059e](https://github.com/pando85/passless/commit/3be059e3a11c23c6d9d2ea07c6fb239638b0d737))
- deps: Update Rust crate syn to v3.0.4 (#441) ([814da19](https://github.com/pando85/passless/commit/814da19732cbc6416e0fe508e5d9a4fe4d99ce27))
- deps: Update Rust crate signal-hook to 0.4 (#442) ([5dbdd08](https://github.com/pando85/passless/commit/5dbdd0830fcf6ab0133e4b80341a8b7a1bbbd7ca))

## [v0.17.0](https://github.com/pando85/passless/tree/v0.17.0) - 2026-08-16

### Added

- Improve Playwright MCP browser integration (#423) ([06eec5e](https://github.com/pando85/passless/commit/06eec5e4b834997b7f1a4c9b113d5379204c1545))

### Testing

- Make browser lease tests deterministic (#424) ([6cc76c0](https://github.com/pando85/passless/commit/6cc76c00f97358134dbe38e8dd52455446af61a8))

## [v0.16.0](https://github.com/pando85/passless/tree/v0.16.0) - 2026-08-15

### Added

- agent: Expose effective authority (#409) ([0b00240](https://github.com/pando85/passless/commit/0b00240ea78078796f0acb5997081289a8a0191e))
- agent: Make same-user enrollment ephemeral (#411) ([af94914](https://github.com/pando85/passless/commit/af9491440ab8f6a0806ec95013bf4c146b9e8b4d))
- agent: Support per-RP credential selection (#415) ([f8f1ec2](https://github.com/pando85/passless/commit/f8f1ec299a2f56e1fc81863de37ea68f903c5957))
- Implement unified same-user and isolated agent modes (#402) ([a6facff](https://github.com/pando85/passless/commit/a6facff70fdeb9b2d1c43cb83cc7eec59e6ca9e7))
- Add same-user catch-all RP authentication (#407) ([7cf04e1](https://github.com/pando85/passless/commit/7cf04e1886c777e6e1aef85d54beb05497fb708d))

### Fixed

- agent: Harden security boundaries and usability (#408) ([ec3a750](https://github.com/pando85/passless/commit/ec3a7506f446806ce0f2e0268b5400c6b9417d25))
- agent: Require dangerous profile acknowledgements (#410) ([86f3bb9](https://github.com/pando85/passless/commit/86f3bb91532abb42c086806d5c4162541f4ecc50))
- agent: Restore same-user Chromium port launches (#418) ([001f17a](https://github.com/pando85/passless/commit/001f17a1d081ad42f8c1cd7815af8fd8a798869f))
- Initialize agent runtime in the background (#406) ([3736c2c](https://github.com/pando85/passless/commit/3736c2c2bb83f26fb1a3e0d2a2feffddb35cd315))
- Resolve PIN UV token E2E test failures (#416) ([cca6c38](https://github.com/pando85/passless/commit/cca6c38b89acef2ea14863bec946922400c45a0f))

### Build

- deps: Update Rust crate clap_complete to v4.6.9 (#403) ([c1508a5](https://github.com/pando85/passless/commit/c1508a5a20a208b487ff474adbc22b76237c6878))
- deps: Update Rust crate clap to v4.6.6 (#404) ([584998e](https://github.com/pando85/passless/commit/584998e39f75192bfb7f6f119e9af3811e8bcd0a))
- deps: Update actions/upload-artifact action to v7 (#405) ([92778a1](https://github.com/pando85/passless/commit/92778a19a79d79cd86333985ae1c911ef3c0ffc4))
- deps: Update Rust crate thiserror to v2.0.20 (#413) ([9d08056](https://github.com/pando85/passless/commit/9d0805660c1bb262eb222086c794568d0b9293b9))
- deps: Update Rust crate zbus to v5.19.0 (#414) ([9722c14](https://github.com/pando85/passless/commit/9722c14339c6266d079c34a9fd9ada63a02a7936))
- deps: Update clechasseur/rs-clippy-check action to v6.0.7 (#419) ([4a96ec0](https://github.com/pando85/passless/commit/4a96ec03d3df98e1673823168de4d4a894eeb1cb))
- deps: Update Rust crate psl to v2.1.224 (#420) ([7a75450](https://github.com/pando85/passless/commit/7a754501f46c1c820421fb36195f1d8473052f31))

## [v0.15.1](https://github.com/pando85/passless/tree/v0.15.1) - 2026-08-05

### Fixed

- Advertise dynamic built-in UV state (#395) ([19f4a14](https://github.com/pando85/passless/commit/19f4a14e71ecef8186f27e6d4eab9be07faa7654))

### Documentation

- Add credential backup and backup-eligibility guide (#391) ([6db1c32](https://github.com/pando85/passless/commit/6db1c32e681cb5148f2be0693e89b09ff882c3a3))

### Build

- deps: Update Rust crate base64 to v0.23.1 (#392) ([e8dca3a](https://github.com/pando85/passless/commit/e8dca3a691bfb53502896e5434f98d063b8f17f5))
- deps: Upgrade soft-fido2 to 0.17.0 (#397) ([9b0e218](https://github.com/pando85/passless/commit/9b0e218b2f86e782168b1375884dd695486d2b38))

## [v0.15.0](https://github.com/pando85/passless/tree/v0.15.0) - 2026-08-01

### Added

- Add encrypted credential backup and restore (#383) ([6f707d6](https://github.com/pando85/passless/commit/6f707d6495bb7171dd1440a96288f708a9a086a1))

### Build

- deps: Update Rust crate clap to v4.6.5 (#381) ([e0d8e2d](https://github.com/pando85/passless/commit/e0d8e2d0b507a671fb5823b056497a6d7745b4dc))
- deps: Update soft-fido2 to 0.16.1 (#387) ([51b6e41](https://github.com/pando85/passless/commit/51b6e419bedbb9f622b4125115a6508cbcac30d6))

## [v0.14.0](https://github.com/pando85/passless/tree/v0.14.0) - 2026-07-31

### Added

- agent: Implement CDP port exposure mode (ADR 0004) (#361) ([09fc630](https://github.com/pando85/passless/commit/09fc630b37b16b0c87f1589fa341d2988bf52bf3))
- tpm: Add portable TPM-resident credential key backend (#354) ([7147b31](https://github.com/pando85/passless/commit/7147b31a40ab33749067645e5d0f85c58d492a0c))
- Add portable TPM credential key provider foundation (#352) ([34d99c3](https://github.com/pando85/passless/commit/34d99c3f1b175c6cf8ed0a8da1522f54eb81ecbc))

### Fixed

- notification: Make Dunst UP prompts actionable (#375) ([e27ed11](https://github.com/pando85/passless/commit/e27ed1115fa9df1c7f9a76f1a6ac50e30bcdaed9))
- pass: Refresh credential index after external sync (#379) ([44161d0](https://github.com/pando85/passless/commit/44161d098b97802f02ebc82edf957a0439f932fc))
- storage: Prevent RP ID path traversal and symlink escape (#334) ([0c41375](https://github.com/pando85/passless/commit/0c41375dd02d3be1f0da47040a951ea3b4d0d197))
- Cfg-gate E2E_AUTO_ACCEPT_STORAGE_ENV to release build unused constant warning (#331) ([f9e540d](https://github.com/pando85/passless/commit/f9e540d0d0b689978d89fb51a08acd4ecd91f14a))
- Update soft-fido2 to 0.14.0 to fix UV retry reset (#344) ([851d554](https://github.com/pando85/passless/commit/851d5546a9c1116ed503a46023889d43c7601618))
- Enforce pass-compatible hierarchical .gpg-id recipient resolution (#351) ([73b30b7](https://github.com/pando85/passless/commit/73b30b72dc8d196a53f020a4fe4e5d68445862ba))
- Allow uv-reset without PIN when no PIN is configured (#366) ([eebe2be](https://github.com/pando85/passless/commit/eebe2be3fdbfe081cc99b9af857eb730c9e2557a))

### Documentation

- TEE hardware compatibility analysis for post-2021 Intel Core processors (#313) ([99b1416](https://github.com/pando85/passless/commit/99b141696b901a240c0395ba941f6f88883266ad))
- Clarify WebAuthn client compatibility and credentialsd integration (#353) ([65d1ca7](https://github.com/pando85/passless/commit/65d1ca75442194819b44b765be047828af031769))
- Expand Android section and professionalize TEE compatibility doc (#364) ([58a3be9](https://github.com/pando85/passless/commit/58a3be9ffc8bbc206bd6837509d9880a877cab61))

### Build

- deps: Update KSXGitHub/github-actions-deploy-aur action to v4.2.0 (#311) ([68a49e0](https://github.com/pando85/passless/commit/68a49e0c79b27bee7c39228ac67446cef8cf3ac5))
- deps: Update Rust crate toml to v1.1.3 (#315) ([de9a7dc](https://github.com/pando85/passless/commit/de9a7dcd76ae7e5084804f1172d1f1b86da54645))
- deps: Update Rust crate syn to v2.0.119 (#316) ([3d43c9a](https://github.com/pando85/passless/commit/3d43c9a83f6d051a4c3da83a1033a0338a27d2f7))
- deps: Update Rust crate clap to v4.6.2 (#317) ([3876373](https://github.com/pando85/passless/commit/3876373d82ecbbc636f2c9482969b5ad32d0eeb3))
- deps: Update Rust crate thiserror to v2.0.19 (#321) ([0cc92ec](https://github.com/pando85/passless/commit/0cc92eceb88cef38b9159ea406b2db5aaa936f59))
- deps: Update Rust crate serde to v1.0.229 (#320) ([7234093](https://github.com/pando85/passless/commit/7234093ba67f4e65db8429e7c366fb2e7b929138))
- deps: Update Rust crate quote to v1.0.47 (#323) ([2d5d3e5](https://github.com/pando85/passless/commit/2d5d3e576a0a952feceba216fd158bea68b30efa))
- deps: Update Rust crate proc-macro2 to v1.0.107 (#322) ([0dee97a](https://github.com/pando85/passless/commit/0dee97a322e18f903ac1ca0691fef5204a941fb8))
- deps: Update Rust crate syn to v3 (#324) ([dce6259](https://github.com/pando85/passless/commit/dce6259479db664dd6591a10743507aa8352cedc))
- deps: Update dependency @simplewebauthn/server to v13.3.2 (#326) ([de58525](https://github.com/pando85/passless/commit/de585254606bb893abe742bf96e5ec0403c68c28))
- deps: Update Rust crate psl to v2.1.219 (#327) ([168a571](https://github.com/pando85/passless/commit/168a571957d801f026b8809d51208ac98cc023c0))
- deps: Update Rust crate tokio to v1.53.0 (#329) ([6986eb9](https://github.com/pando85/passless/commit/6986eb9329f1071198eb899e95a95955c83f6a45))
- deps: Update Rust crate zbus to v5.18.0 (#330) ([843617e](https://github.com/pando85/passless/commit/843617e06758ac40f619c4fd959cd679060a946a))
- deps: Update actions/setup-node action to v7 (#332) ([574cbfb](https://github.com/pando85/passless/commit/574cbfb23b7674387cdf742788e4cbceda72d247))
- deps: Update dependency node to v24 (#333) ([d8aea99](https://github.com/pando85/passless/commit/d8aea99092ea5bc312a0de203243f3b3d2b82651))
- deps: Update Rust crate syn to v3.0.1 (#335) ([42868bf](https://github.com/pando85/passless/commit/42868bf4af7e4a7534d48eb63b81de09e24c56a9))
- deps: Update Rust crate syn to v3.0.2 (#337) ([2aedb4a](https://github.com/pando85/passless/commit/2aedb4ae6714aa77baf4fd1dd3003772f32581ac))
- deps: Update dependency ubuntu to v24 (#336) ([8f58443](https://github.com/pando85/passless/commit/8f5844371e4825ec0a2ac0f64d8fc2b1c00fb2f9))
- deps: Update actions/setup-python action to v7 (#338) ([e259ae4](https://github.com/pando85/passless/commit/e259ae4da347345a15fe5b5b93745ae28d77d98d))
- deps: Update Rust crate serde_json to v1.0.151 (#340) ([2848f17](https://github.com/pando85/passless/commit/2848f175c5a0700e299cb548b72befccc9fbcf0c))
- deps: Update Rust crate clap to v4.6.3 (#339) ([fb237f4](https://github.com/pando85/passless/commit/fb237f4e2089ea033ee2b2bf99919265dd45d8df))
- deps: Update Rust crate tokio to v1.53.1 (#342) ([c53d1d5](https://github.com/pando85/passless/commit/c53d1d5984cd539c3648d1b41e7c9e21300c5326))
- deps: Update Rust crate libc to v0.2.187 (#341) ([0acf734](https://github.com/pando85/passless/commit/0acf734400918fc7bd74a89a0270f1005b3a88ca))
- deps: Update Rust crate libc to v0.2.188 (#343) ([39248f5](https://github.com/pando85/passless/commit/39248f51259c0987edad72acb466f5d1b3179e31))
- deps: Update Rust crate clap to v4.6.4 (#347) ([c9fc42d](https://github.com/pando85/passless/commit/c9fc42d89704d5c58c841debf6aeb49a5893bfb6))
- deps: Update Rust crate libc to v0.2.189 (#348) ([ca6aa66](https://github.com/pando85/passless/commit/ca6aa66111ef75d4380173044b3ee71014de6c10))
- deps: Update Rust crate psl to v2.1.220 (#349) ([090337f](https://github.com/pando85/passless/commit/090337f443fb5fe572c036da8489a6f6b9bb0e08))
- deps: Update Rust crate syn to v3.0.3 (#350) ([c3c6653](https://github.com/pando85/passless/commit/c3c6653118120f314b7394feaebf2ecdb8e9e70a))
- deps: Update Rust crate base64 to 0.23 (#358) ([0cf7744](https://github.com/pando85/passless/commit/0cf7744190eaaf6aa96225c39ec36603a35bc657))
- deps: Update Rust crate aes to v0.9.1 (#359) ([d33c6ff](https://github.com/pando85/passless/commit/d33c6ff3e578d73f885e98a563098f679ff79630))
- deps: Update Rust crate psl to v2.1.221 (#360) ([d07b71d](https://github.com/pando85/passless/commit/d07b71d5d1d2ddb0665f8a418230d034e1a27768))
- deps: Update Rust crate psl to v2.1.222 (#362) ([e3bf7d9](https://github.com/pando85/passless/commit/e3bf7d99ac59d23547be31cc681351ca2a89eb89))
- deps: Update clechasseur/rs-clippy-check action to v6.0.6 (#367) ([7d3ea69](https://github.com/pando85/passless/commit/7d3ea69e575a40d5a40e898fa9cf6a85376bb032))
- deps: Update Rust crate aes to v0.9.2 (#368) ([1f73f22](https://github.com/pando85/passless/commit/1f73f225a6a97fa8c968867ab26963df2e615e6a))
- deps: Update Rust crate psl to v2.1.223 (#371) ([b389b03](https://github.com/pando85/passless/commit/b389b0344fcb8eacd8bf0a49b7f1ca9aae5fcfd1))
- deps: Update Rust crate clap_complete to v4.6.8 (#372) ([aae99ee](https://github.com/pando85/passless/commit/aae99ee1be0caf7707517aa29f0b1b8f50153c0f))
- deps: Update Rust crate toml to v1.1.4 (#374) ([9c3c392](https://github.com/pando85/passless/commit/9c3c3929f3619d5507811cd2e7246cfa67a2e225))
- deps: Update actions/stale action to v11 (#373) ([b83aa84](https://github.com/pando85/passless/commit/b83aa8445e8cdfee51dce482dfd33d79d036d221))
- deps: Update Rust crate darling to 0.24 (#378) ([d6a5aaf](https://github.com/pando85/passless/commit/d6a5aaf2b5de8d55a9244db4f1b4982858c450fc))

### Chore

- Update Cargo.lock (#328) ([1432bec](https://github.com/pando85/passless/commit/1432bece7b9ec54bc0e3cd223740a58d9868b598))

## [v0.13.0](https://github.com/pando85/passless/tree/v0.13.0) - 2026-07-12

### Added

- pin: Make UV retry limit configurable (#303) ([95319ae](https://github.com/pando85/passless/commit/95319aef6e7f696ef716bf80422ae2a86293368e))

### Fixed

- runtime: Prevent concurrent daemons from sharing backend state (#305) ([14c2d93](https://github.com/pando85/passless/commit/14c2d9392f715d38e98f20f5002d9b8159bf888d))
- uv: Make UV retry exhaustion visible and preserve UV-blocked errors (#304) ([f72532b](https://github.com/pando85/passless/commit/f72532bab1b81498aa329092e5d7d68fed4736cb))

### Documentation

- Add runtime permissions and hardened setup guide (#299) ([c5b7b3a](https://github.com/pando85/passless/commit/c5b7b3a97ef87ef614f66f745d84317823202de5))

### Chore

- Improve release tooling for shallow clones (#296) ([ff430f0](https://github.com/pando85/passless/commit/ff430f04a3dba4e8c98e9c8bfd01e3c90dcbea08))

## [v0.12.0](https://github.com/pando85/passless/tree/v0.12.0) - 2026-07-06

### Added

- Add authenticated uv retry reset (#295) ([6ea14bf](https://github.com/pando85/passless/commit/6ea14bf7c99bbf9f3c12fa5d17a424f7d0816f83))

### Fixed

- Add user directories to PATH in systemd service (#278) ([03ac850](https://github.com/pando85/passless/commit/03ac8504e74b26e18ff9cb033091b05ce6581f79))

### Documentation

- Add Android passkey compatibility section to README (#291) ([4e5cad4](https://github.com/pando85/passless/commit/4e5cad4061fc5f4270971399a6aa5486e30950e0))

### Build

- deps: Update Rust crate rpassword to v7.5.4 (#274) ([98bda86](https://github.com/pando85/passless/commit/98bda86169c27fc13d65da7ece9ce96c42f6761e))
- deps: Update Rust crate log to v0.4.31 (#275) ([4ca1cfa](https://github.com/pando85/passless/commit/4ca1cfa2c2191156dddd7d8cc8c465f64e173ebb))
- deps: Update Rust crate log to v0.4.32 (#276) ([a592636](https://github.com/pando85/passless/commit/a592636a55ad97e9e98a229ec58447e867ce944a))
- deps: Update Rust crate zeroize to v1.9.0 (#279) ([fe2572a](https://github.com/pando85/passless/commit/fe2572a86c0377a78131925fdc2942db8a51cdec))
- deps: Update Rust crate notify-rust to v4.18.0 (#281) ([f127707](https://github.com/pando85/passless/commit/f1277077013af060608c8bab60ad14212d2608ba))
- deps: Update Rust crate syn to v2.0.118 (#280) ([349dc1f](https://github.com/pando85/passless/commit/349dc1f62a65da816510e53233854323e5d82048))
- deps: Update actions/checkout action to v7 (#282) ([34958dc](https://github.com/pando85/passless/commit/34958dc474d6197d023955b4f416a69ba07e5434))
- deps: Update Rust crate log to v0.4.33 (#283) ([8ad2861](https://github.com/pando85/passless/commit/8ad2861a0b6306f406abda7f45cb3b2e1ecbc1b0))
- deps: Update Rust crate quote to v1.0.46 (#284) ([d97eb18](https://github.com/pando85/passless/commit/d97eb184a144cd6c6b10a3f3e444c4f5100bf22a))
- deps: Update actions/cache action to v6 (#285) ([248d01f](https://github.com/pando85/passless/commit/248d01fcf48aa6e741b6ab2bd9133f2a1be45cc0))
- deps: Update clechasseur/rs-clippy-check action to v6.0.5 (#286) ([1ac1b1b](https://github.com/pando85/passless/commit/1ac1b1b58bfa77484fdaecbae4637a3dcdb4f5f8))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.26.0 (#287) ([9bd8637](https://github.com/pando85/passless/commit/9bd86373459f8ddb3752909504b7305980568f90))
- deps: Update Rust crate env_logger to v0.11.11 (#288) ([36a298a](https://github.com/pando85/passless/commit/36a298a8b787378dba4e193cb4d5722164b4122b))
- deps: Update Rust crate aes-gcm to 0.11 (#289) ([e282356](https://github.com/pando85/passless/commit/e2823567f0f5e3107424aa89633c5a61981684af))
- deps: Update Rust crate clap_complete to v4.6.6 (#292) ([10b1be2](https://github.com/pando85/passless/commit/10b1be2530f9f1c4328503d64fbdac5d2db74ebd))
- deps: Update Rust crate clap_complete to v4.6.7 (#293) ([499c73f](https://github.com/pando85/passless/commit/499c73fa183fd687481e1ee55e0e3cb79610c90e))

## [v0.11.2](https://github.com/pando85/passless/tree/v0.11.2) - 2026-05-28

### Fixed

- Improve logging and TPM performance for browser freeze issue (#272) ([5a44ef5](https://github.com/pando85/passless/commit/5a44ef5add3199cb0b0ace4fa5b421820bc388b3))

## [v0.11.1](https://github.com/pando85/passless/tree/v0.11.1) - 2026-05-25

### Fixed

- Restore `always_uv` setting to respect the security config instead of the hardcoded value introduced in v0.11.0. Users who have `security.always_uv` enabled will now have it applied correctly again (#270) ([1ad9128](https://github.com/pando85/passless/commit/1ad9128572e9dca398147011f3ca1dda6159552d))

### Build

- deps: Update Rust crate log to v0.4.30 (#269) ([c69e8f2](https://github.com/pando85/passless/commit/c69e8f289c96e7533073a0e4a6e9cc3e997e6042))

## [v0.11.0](https://github.com/pando85/passless/tree/v0.11.0) - 2026-05-24

### Fixed

- Use Critical urgency for prompt notifications (#246) ([d1214bd](https://github.com/pando85/passless/commit/d1214bd1067fca0312b9eb5109e22af0c492eda9))
- **BREAKING:** Support userless passkey login by no longer advertising `alwaysUv=true` in authenticator options (#265) ([a0965dc](https://github.com/pando85/passless/commit/a0965dc94e700e31d1aa6a6e54531627feab841d)). Even when `security.always_uv` is enabled, the CTAP `alwaysUv` capability is no longer advertised. Notification-based user verification is still preserved internally, but clients that relied on CTAP `alwaysUv` capability advertisement may choose different PIN/UV flows. This change is required for browser userless passkey login compatibility.

### Build

- deps: Update Rust crate clap_complete to v4.6.1 (#231) ([c541dbc](https://github.com/pando85/passless/commit/c541dbc46c28817d9ceafe5389d955bef2c70769))
- deps: Update Rust crate clap_complete to v4.6.2 (#233) ([c49bd62](https://github.com/pando85/passless/commit/c49bd620577a338175d2fffa3f75ebb5a72c729f))
- deps: Update Rust crate libc to v0.2.185 (#234) ([e2a7f65](https://github.com/pando85/passless/commit/e2a7f6522634cf0d3ef5230759255eabb110bb5f))
- deps: Update Rust crate notify-rust to v4.15.0 (#235) ([23990c5](https://github.com/pando85/passless/commit/23990c5baae71443ccaa74473112c835895d008e))
- deps: Update Rust crate clap to v4.6.1 (#236) ([0f139b0](https://github.com/pando85/passless/commit/0f139b0f8c8dda2c4780a31f6c89d22942447848))
- deps: Update KSXGitHub/github-actions-deploy-aur action to v4.1.3 (#237) ([dcc0e68](https://github.com/pando85/passless/commit/dcc0e6847cb8877751814a873c32308a6254d7ea))
- deps: Update Rust crate notify-rust to v4.16.0 (#238) ([e88bdb1](https://github.com/pando85/passless/commit/e88bdb18be30518494e5f9754baf23b9eb919237))
- deps: Update softprops/action-gh-release action to v3 (#232) ([337973d](https://github.com/pando85/passless/commit/337973d5aba43dc5ae60ca3769e2adaab454ba16))
- deps: Update clechasseur/rs-clippy-check action to v6 - abandoned (#239) ([bc1c2d2](https://github.com/pando85/passless/commit/bc1c2d210d1200179439d8a84be88ca796706090))
- deps: Update Rust crate shadow-rs to v2 (#242) ([477b389](https://github.com/pando85/passless/commit/477b389917c9f28695daff5556561294c8d6670d))
- deps: Update Rust crate libc to v0.2.186 (#243) ([75d28bb](https://github.com/pando85/passless/commit/75d28bbd1c63ae92e26b3269d624f692053b66cd))
- deps: Update clechasseur/rs-clippy-check action to v6.0.3 (#244) ([dc0e691](https://github.com/pando85/passless/commit/dc0e691e4ad42ffaad73df48685280ecf9dd8adc))
- deps: Update Rust crate tss-esapi to v7.7.0 (#245) ([b51820d](https://github.com/pando85/passless/commit/b51820d01ae216cde7f0bea362a69932679ecfa9))
- deps: Update Rust crate clap_complete to v4.6.3 (#247) ([7cd530c](https://github.com/pando85/passless/commit/7cd530c7ca3e38712f57995f4d19b3d9c771cbd5))
- deps: Update Rust crate rpassword to v7.5.0 (#248) ([81f0b1a](https://github.com/pando85/passless/commit/81f0b1abde704424fed495e6a31f22db9a0a1dd7))
- deps: Update Rust crate rpassword to v7.5.1 (#249) ([fb1dc59](https://github.com/pando85/passless/commit/fb1dc5934d941483bb9d299a3357b7d050e1da03))
- deps: Update Rust crate notify-rust to v4.16.1 (#250) ([78d8417](https://github.com/pando85/passless/commit/78d8417d59723949cc18feaf0c551981e1e06cf8))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.25.0 (#251) ([1ad97f6](https://github.com/pando85/passless/commit/1ad97f622dfcb3847cb9ddb632907963ffedebcb))
- deps: Update Rust crate rpassword to v7.5.2 (#252) ([72fdec4](https://github.com/pando85/passless/commit/72fdec401d716d5c68454f3057fe5e6906de4a2c))
- deps: Update Rust crate notify-rust to v4.17.0 (#253) ([9d4b9ab](https://github.com/pando85/passless/commit/9d4b9abd09e5ccca9794402a78517bc83ec85f42))
- deps: Update clechasseur/rs-clippy-check action to v6.0.4 (#254) ([89d0064](https://github.com/pando85/passless/commit/89d00645b1dbae183218ededdae90ce6a52fc1d1))
- deps: Update Rust crate clap_complete to v4.6.4 (#255) ([3859979](https://github.com/pando85/passless/commit/3859979d4cd330c1447aed28035b49b8e4ffd2b9))
- deps: Update Rust crate nix to v0.31.3 (#256) ([c2d5d0f](https://github.com/pando85/passless/commit/c2d5d0f7329a83383e5658994628d16c5f64aca9))
- deps: Update Rust crate clap_complete to v4.6.5 (#258) ([d05b255](https://github.com/pando85/passless/commit/d05b255d342c9562ab50c81526b4ece32b8f81ec))
- deps: Update Rust crate git2 to 0.21 (#259) ([c7a4177](https://github.com/pando85/passless/commit/c7a4177d8073dca98fece07df2706c58c3ab93e4))
- deps: Update mindsers/changelog-reader-action action to v2.3.0 (#260) ([2071ad0](https://github.com/pando85/passless/commit/2071ad0a40ae16be8f4815f4a32b35683b42219c))
- deps: Update mindsers/changelog-reader-action action to v2.4.0 (#261) ([6b74366](https://github.com/pando85/passless/commit/6b743662bea4fe72c6bb3f620e020396654a5d2e))
- deps: Update Rust crate serde_json to v1.0.150 (#263) ([e65d495](https://github.com/pando85/passless/commit/e65d49566e765f21272c67d81b847492df230949))
- deps: Update Rust crate rpassword to v7.5.3 (#264) ([27b4e48](https://github.com/pando85/passless/commit/27b4e485029c98671b05613833b1fd26bbb29ff4))

### Refactor

- Extract duplicated auth pattern to helper function ([d24eed3](https://github.com/pando85/passless/commit/d24eed3a494f059bcc0392e846a77a28a79abcd5))

### Chore

- Improve release script and update release skill (#262) ([7174096](https://github.com/pando85/passless/commit/71740969586b60d4aa4de655794a7a5d952edfc0))

## [v0.10.1](https://github.com/pando85/passless/tree/v0.10.1) - 2026-04-09

### Fixed

- Add PIN fallback for credential management when UV unavailable ([513d58c](https://github.com/pando85/passless/commit/513d58c6ecf8ac597e8a18ccc454d169e87f6b37))

## [v0.10.0](https://github.com/pando85/passless/tree/v0.10.0) - 2026-03-23

### Added

- Split PIN state into config and retries files for pass backend ([42bea86](https://github.com/pando85/passless/commit/42bea860fc8cdb4302c810d346bfde0ed9e99166))

### Fixed

- Use correct path for cargo install in workspace ([82eed51](https://github.com/pando85/passless/commit/82eed5186347663a8034202529de3e786e9130fb))
- Pull latest PIN config from git before loading ([19cf0d1](https://github.com/pando85/passless/commit/19cf0d1f08cf1dd5c1f946a6019c455d20657f1c))
- Resolve thread safety and PartialEq issues in PassPinStorage ([902ef16](https://github.com/pando85/passless/commit/902ef1625c5fc451ee91a2b77bee972f30a51bd5))
- Handle RwLock poisoning gracefully in PassPinStorage ([405ede5](https://github.com/pando85/passless/commit/405ede5a306036806118ee6c9fafc0fcbea7397e))

### Build

- deps: Update Rust crate toml to v1.0.7 ([05d19c4](https://github.com/pando85/passless/commit/05d19c416951332fa325aa83a883823a183a68fa))
- deps: Update Rust crate toml to v1.1.0 ([47fc190](https://github.com/pando85/passless/commit/47fc1902063a8ac4141fdd2d321489410e7ed0d6))
- deps: Update Rust crate env_logger to v0.11.10 ([6477b6a](https://github.com/pando85/passless/commit/6477b6a85a48bda70ef501b3cddb38e2abb099c7))

### Styling

- Fix import ordering in tpm.rs ([2fe755c](https://github.com/pando85/passless/commit/2fe755c72fe401c7018beb3810224e924924dae6))

## [v0.9.3](https://github.com/pando85/passless/tree/v0.9.3) - 2026-03-13

### Fixed

- Remove redundant default attribute on constant_signature_counter ([595f781](https://github.com/pando85/passless/commit/595f781216249460f6075d3617b8c735056f045c))
- Use ClapSerde::Opt for config deserialization to respect defaults ([5fd2496](https://github.com/pando85/passless/commit/5fd2496e5dd1de669137c45cecdf120f3ee374c8))
- Use toml::Value for proper serialization in config print ([ea680d0](https://github.com/pando85/passless/commit/ea680d0d8231fe6b395e5469cfcde5917c2851d9))

### Build

- deps: Update Rust crate soft-fido2 to v0.12.2 ([d9a58df](https://github.com/pando85/passless/commit/d9a58df21bc75027bc85e58184b8cbbca1f8ce75))

## [v0.9.2](https://github.com/pando85/passless/tree/v0.9.2) - 2026-03-13

### Fixed

- Return AcceptedWithUp from request_uv to prevent double notification ([1c94602](https://github.com/pando85/passless/commit/1c946023b66b284a8c433ddb17c1bb6fe2105875))

### Build

- deps: Update Rust crate clap_complete to v4.6.0 ([7ed53b8](https://github.com/pando85/passless/commit/7ed53b8c20844128b4c0f3c3d197e0c8571e9817))
- deps: Update Rust crate clap to v4.6.0 ([3c5fe4e](https://github.com/pando85/passless/commit/3c5fe4ed182e8409017a2ed51a15fe1094e44eba))

## [v0.9.1](https://github.com/pando85/passless/tree/v0.9.1) - 2026-03-12

### Added

- Add configurable PIN enforcement policies ([456ad31](https://github.com/pando85/passless/commit/456ad31ee5f9d858365f201796f214b4cb725053))
- Update soft-fido2 to 0.12.1 for proper PIN prompting ([fe549e2](https://github.com/pando85/passless/commit/fe549e2f4df73dcb9842b53b1675316116c15a37))

### Fixed

- Prevent duplicate credential entries when updating sign counter ([3d3f91a](https://github.com/pando85/passless/commit/3d3f91ae7e2cf7dcada1764326d8ae677602024c))

### Build

- deps: Update Rust crate clap_complete to v4.5.67 ([75aeba6](https://github.com/pando85/passless/commit/75aeba6d733a8798522dae510f6e0df03bfa00af))
- deps: Update Rust crate clap to v4.5.61 ([1967937](https://github.com/pando85/passless/commit/19679375a6827410b869fa117e78654d7d910ee4))

## [v0.9.0](https://github.com/pando85/passless/tree/v0.9.0) - 2026-03-11

### Added

- Add PIN storage infrastructure ([69336a4](https://github.com/pando85/passless/commit/69336a420382f4c5251be3c22145efecc8ad5c19))
- Implement PIN set and change commands ([bee72b9](https://github.com/pando85/passless/commit/bee72b9625a491191c184f1edfb0ec6e9e0544c5))
- Wire up PIN storage backends in main.rs ([f683e45](https://github.com/pando85/passless/commit/f683e45b9d06aab4d43fae549e5b88334acba2bc))

### Build

- deps: Update Rust crate tempfile to v3.27.0 ([d9bb6d1](https://github.com/pando85/passless/commit/d9bb6d15249aa5e4248223790da8d1cf6a65fd34))

### Testing

- Add E2E test for PIN set and change commands ([7d26fac](https://github.com/pando85/passless/commit/7d26fac7ee8fe53b4b4f9cc982f5cf230fb4c608))

### Chore

- Disable subject-case commitlint rule ([7a0e6c3](https://github.com/pando85/passless/commit/7a0e6c3571c9e6e97d88d301124b9a27c79454b9))

## [v0.8.2](https://github.com/pando85/passless/tree/v0.8.2) - 2026-03-11

### Build

- Prepare for soft-fido2 0.11.2 ([3c00503](https://github.com/pando85/passless/commit/3c0050376c5f7d2be90ddf891aa508b9c164615d))

## [v0.8.1](https://github.com/pando85/passless/tree/v0.8.1) - 2026-03-10

### Revert

- Downgrade to soft-fido 0.10 ([1b8cc91](https://github.com/pando85/passless/commit/1b8cc91c743b0ffb55ebf21f63b217af90c076b5))

## [v0.8.0](https://github.com/pando85/passless/tree/v0.8.0) - 2026-03-10

### Added

- Add eddsa support for ssh sk keys ([f1c5770](https://github.com/pando85/passless/commit/f1c5770f5aefeee35f49e9003da583ea77df0a97))

### Fixed

- Ensure files and directories are created with user-only permissions ([1c5ca50](https://github.com/pando85/passless/commit/1c5ca50b43a591cfe658d0661cdcfd55c7b57cb9))
- Remove duplicate code in local/init.rs ([cf3e7c9](https://github.com/pando85/passless/commit/cf3e7c9567f1e91c745ada815ef3c6aeb0fc4f59))
- Resolve duplicate definitions and import issues ([d07e629](https://github.com/pando85/passless/commit/d07e629a3dcb45b0f8466dc73e54f9cbb59a0220))
- Allow dead code for write_secure_file utility ([b82a9ee](https://github.com/pando85/passless/commit/b82a9eec535f4cb3893fc4c2e7156ec946dbc002))
- Simplify create_secure_dir_all to only set permissions on target ([ac43b10](https://github.com/pando85/passless/commit/ac43b101b60c79fa8a208babd9a1a808d0e6a445))

### Build

- deps: Update Rust crate syn to v2.0.116 ([9898065](https://github.com/pando85/passless/commit/9898065836fc749ce25a2777348c02aaff77262c))
- deps: Update Rust crate toml to v1.0.2 ([2fb012e](https://github.com/pando85/passless/commit/2fb012ed09654470ea08e6dfffce855cd134ae67))
- deps: Update Rust crate clap to v4.5.59 ([a889c11](https://github.com/pando85/passless/commit/a889c1139021cf1ab21869e70d80909816ff4fe4))
- deps: Update Rust crate toml to v1.0.3 ([72388a6](https://github.com/pando85/passless/commit/72388a6073b35ac8aa1286104ea1acdc6fea4c9d))
- deps: Update Rust crate clap to v4.5.60 ([1137a85](https://github.com/pando85/passless/commit/1137a8564e37dd16b0a6cc1a01ff39e41a567664))
- deps: Update Rust crate syn to v2.0.117 ([5e25d7d](https://github.com/pando85/passless/commit/5e25d7de6a91201a0a35c0fe53088e056f3c1f40))
- deps: Update Rust crate nix to v0.31.2 ([39a8e95](https://github.com/pando85/passless/commit/39a8e95d2c996468ef1c49a6e62cd0e48a7aac77))
- deps: Update Rust crate tempfile to v3.26.0 ([6f93f2e](https://github.com/pando85/passless/commit/6f93f2e2f6e1b6cb5d0d9ff8513f73e574c9131d))
- deps: Update Rust crate quote to v1.0.45 ([e1d8fa0](https://github.com/pando85/passless/commit/e1d8fa027ad5291870dcc4f37492624995ad26d7))
- deps: Update Rust crate toml to v1.0.4 ([4631c1d](https://github.com/pando85/passless/commit/4631c1d6ff18f1267085e8b4d87674b2ab128227))
- deps: Update Rust crate toml to v1.0.6 ([e5ae4cc](https://github.com/pando85/passless/commit/e5ae4ccf37ac197f652b05564b3831af4ab17328))
- deps: Update Rust crate libc to v0.2.183 ([c54a03d](https://github.com/pando85/passless/commit/c54a03d4273868ac3068fa7967890d9097e85358))
- deps: Update Rust crate shadow-rs to v1.7.1 ([6f29752](https://github.com/pando85/passless/commit/6f297525df3c2fe3e6a2b70739bc1651a5f3be1a))

## [v0.7.6](https://github.com/pando85/passless/tree/v0.7.6) - 2026-02-14

### Added

- Improve error handling and add comprehensive tests ([3ebd823](https://github.com/pando85/passless/commit/3ebd823ba5a3ec9b36ace4aa806b52cba676e024))

### Fixed

- Resolve all compilation errors in error handling and testing branch ([faad274](https://github.com/pando85/passless/commit/faad2743e5986c4ef156f62068a65516e039a15f))
- Credential list now reflects changes immediately ([508541a](https://github.com/pando85/passless/commit/508541a1ed927cb43f8b4017f95621f5b7a2e610))

### Build

- deps: Update Rust crate ctrlc to v3.5.2 ([2e7edf9](https://github.com/pando85/passless/commit/2e7edf92a78d7cfdd976e1056a5625e922ea2117))
- deps: Update Rust crate clap_complete to v4.5.66 ([72ccd25](https://github.com/pando85/passless/commit/72ccd2562b651ab4fc363ba464af4725b6a4238e))
- deps: Update Rust crate clap to v4.5.58 ([abc38c0](https://github.com/pando85/passless/commit/abc38c0b7fe602c8e0e5884ea12cf208f4301977))
- deps: Update Rust crate env_logger to v0.11.9 ([dd761a8](https://github.com/pando85/passless/commit/dd761a89a10421b768b8bc9f1322e1ea0e335dc0))
- deps: Update Rust crate toml to v1 ([6ca7e1a](https://github.com/pando85/passless/commit/6ca7e1ad60a7f64713f94d50a995de11df5afcc9))
- deps: Update Rust crate syn to v2.0.115 ([f71ac70](https://github.com/pando85/passless/commit/f71ac70407da544ae62ac4922fc565d02df2cd1e))
- deps: Update Rust crate toml to v1.0.1 ([9eb463b](https://github.com/pando85/passless/commit/9eb463bb324f9d7bd9db37cf266e7bce5e4a7489))

## [v0.7.5](https://github.com/pando85/passless/tree/v0.7.5) - 2026-02-10

### Build

- Fix hidapi linking in AUR build ([c0b6ba2](https://github.com/pando85/passless/commit/c0b6ba265e02f308bd1f4fd4a80d7fb5c1fd0eae))

## [v0.7.4](https://github.com/pando85/passless/tree/v0.7.4) - 2026-02-10

### Build

- deps: Update Rust crate toml to v0.9.12 ([d3a9c03](https://github.com/pando85/passless/commit/d3a9c03712bf8064039bb8e4849a670808858386))
- Force system libgit2 for AUR build compatibility ([1f62032](https://github.com/pando85/passless/commit/1f620328965e99df1fccdca1a689c2587dea227b))
- Force system hidapi for AUR build compatibility ([7c9d6b7](https://github.com/pando85/passless/commit/7c9d6b70060cb207792709fc207b958aa47c3c02))

## [v0.7.3](https://github.com/pando85/passless/tree/v0.7.3) - 2026-02-10

### Build

- deps: Update Rust crate tempfile to v3.25.0 ([422585b](https://github.com/pando85/passless/commit/422585b34d769f76c1d4d40b64d09da7d5d2fe03))

## [v0.7.2](https://github.com/pando85/passless/tree/v0.7.2) - 2026-02-09

### Fixed

- Fix AUR installation failure due to git2 linking issues ([#125](https://github.com/pando85/passless/issues/125))

## [v0.7.1](https://github.com/pando85/passless/tree/v0.7.1) - 2026-01-18

### Documentation

- Add build requirements to development docs ([55f6e4b](https://github.com/pando85/passless/commit/55f6e4b502dcc0b9c097fdb67d5c2709998c1cd3))

### Build

- deps: Update Rust crate clap to v4.5.54 ([b6dada4](https://github.com/pando85/passless/commit/b6dada4f0e99ee22c40e1ca197501809fdb15a46))
- deps: Update Rust crate clap_complete to v4.5.65 ([cd86593](https://github.com/pando85/passless/commit/cd8659363c0aa4d6d0141b68652b9877decaf113))
- deps: Update Rust crate proc-macro2 to v1.0.105 ([666c737](https://github.com/pando85/passless/commit/666c7370e8f190e82a9fcdb4a314eeacccd44e35))
- deps: Update Rust crate syn to v2.0.114 ([dc572a8](https://github.com/pando85/passless/commit/dc572a83474259b16c5d9897a32628c442e4e3a2))
- deps: Update Rust crate serde_json to v1.0.149 ([724774b](https://github.com/pando85/passless/commit/724774bc54ab93223b9a8d4479e2d1842c30abdc))
- deps: Update Rust crate quote to v1.0.43 ([3a14816](https://github.com/pando85/passless/commit/3a14816c13d4668479d9600260c9dd8aecd8ef6f))
- deps: Update Rust crate libc to v0.2.180 ([1df5108](https://github.com/pando85/passless/commit/1df510834979f46a1ff3828ede26e08345686ba5))
- deps: Update Rust crate log to v0.4.29 ([53982bd](https://github.com/pando85/passless/commit/53982bd2cd7e304973982b39458890c86432f2bf))
- deps: Update pre-commit hook adrienverge/yamllint to v1.38.0 ([dd08a66](https://github.com/pando85/passless/commit/dd08a66d28eea7f42788e7cf24e8b21e25896f7a))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.24.0 ([b5289d7](https://github.com/pando85/passless/commit/b5289d7811075fbdbe1ffbeea746934b14dd63c4))
- deps: Update Rust crate darling to 0.23 ([6431cc4](https://github.com/pando85/passless/commit/6431cc46f6766f0b26d6c7529c1d00d5af4e97f8))
- deps: Update Rust crate nix to 0.30 ([38e8432](https://github.com/pando85/passless/commit/38e8432a3c8449fd77724f529b7502fe6b0d49ce))
- deps: Update Rust crate shadow-rs to v1.5.0 ([6d04f0f](https://github.com/pando85/passless/commit/6d04f0f2ba1382e621ec188dc770e1567063f75d))
- deps: Update Rust crate tempfile to v3.24.0 ([de0e411](https://github.com/pando85/passless/commit/de0e4114e027c6c2a3d7590f2eb4b2e7660f0b81))
- deps: Update Rust crate toml to 0.9 ([4674965](https://github.com/pando85/passless/commit/4674965978f4a2de66b5e87645dc281f41154444))
- deps: Update actions/cache action to v5 ([5d9f68e](https://github.com/pando85/passless/commit/5d9f68ec1bfe30a1b9ea34203c949d8cb7c15a78))
- deps: Update actions/checkout action to v6 ([b446d73](https://github.com/pando85/passless/commit/b446d73850c5809c44193654c502e262ae825f12))
- deps: Update Rust crate prs-lib to v0.5.6 ([cd01c34](https://github.com/pando85/passless/commit/cd01c34a9b510bcc066d48bb0eeef9cff361049a))
- deps: Update Rust crate dirs to v6 ([82868e2](https://github.com/pando85/passless/commit/82868e23b0b3c1401706d4a0b20fe7b39070dc1f))
- deps: Update Rust crate thiserror to v2.0.18 ([4d519ce](https://github.com/pando85/passless/commit/4d519ce0392d5d52d76352b375032caede0513f0))
- deps: Update soft-fido2 to 0.10.1 ([2356efb](https://github.com/pando85/passless/commit/2356efb10cd06315e38bf58345350ab3468c3aee))

### Refactor

- Move tpm backend to feature gate ([66dc244](https://github.com/pando85/passless/commit/66dc2446aa0162c404e12a90e23c64f61b762d7b))

## [v0.7.0](https://github.com/pando85/passless/tree/v0.7.0) - 2025-12-17

### Added

- Add notification timeout for user presence ([5966fb8](https://github.com/pando85/passless/commit/5966fb8ccebe4ac34caeb84592d0612cacff5af6))

### Build

- deps: Update soft-fido2 to version 0.10.0 ([f7d5311](https://github.com/pando85/passless/commit/f7d53116fe2cc7551a264981f8906fae342df90b))

## [v0.6.6](https://github.com/pando85/passless/tree/v0.6.6) - 2025-12-14

### Fixed

- Change verbosity level when decrypting credentials fails ([2d1be63](https://github.com/pando85/passless/commit/2d1be6360ef1544e804abaa474a137cfe3f9e715))

## [v0.6.5](https://github.com/pando85/passless/tree/v0.6.5) - 2025-12-10

### Build

- deps: Update soft-fido2 to version 0.9.0 ([1f97ad2](https://github.com/pando85/passless/commit/1f97ad2ba7e9ff50c8de0cd0007e5e718275b810))

## [v0.6.4](https://github.com/pando85/passless/tree/v0.6.4) - 2025-12-10

### Build

- deps: Update soft-fido2 to version 0.8.0 ([83109a4](https://github.com/pando85/passless/commit/83109a452e1bd26882187f6852b2c318c688a1b8))

### Refactor

- Remove dead code ([d1c1a6c](https://github.com/pando85/passless/commit/d1c1a6cefc8a99ea7f94301235308a0e767f31c3))

## [v0.6.3](https://github.com/pando85/passless/tree/v0.6.3) - 2025-12-09

### Added

- Add build information to version arg ([5871272](https://github.com/pando85/passless/commit/58712721269e70a4b524d2a907b2e0e1a4aa37ef))

### Documentation

- Extend security warning with detailed information ([93c243c](https://github.com/pando85/passless/commit/93c243cac56be4f92bd724a927354bf61acc5364))

### Build

- Update AUR packages description ([d6fd966](https://github.com/pando85/passless/commit/d6fd9667133c13183f5a18a9021b6e4a25640dde))

### Refactor

- Remove AI slop ([19d24fd](https://github.com/pando85/passless/commit/19d24fd75a895373ac2196c84839a034ffce9c62))

### Testing

- Support configurable USB device IDs for multi-device e2e test ([aa5a482](https://github.com/pando85/passless/commit/aa5a48269f3841d6fa6e46fab858a753a1c6d0dc))

## [v0.6.2](https://github.com/pando85/passless/tree/v0.6.2) - 2025-12-05

### Added

- Decouple storage format from soft-fido2 serialization ([85980df](https://github.com/pando85/passless/commit/85980dfc6a7cfce4b789fd65afa52f8a3cada794))

### Build

- deps: Update soft-fido2 to version 0.6.1 ([03c618f](https://github.com/pando85/passless/commit/03c618fea13d205eeaa2be7e0c8163069a068b12))

## [v0.6.1](https://github.com/pando85/passless/tree/v0.6.1) - 2025-12-02

### Build

- Upload files once on release ([7809c30](https://github.com/pando85/passless/commit/7809c3070ce69c45fd9fbc82972fbda224c7c687))

## [v0.6.0](https://github.com/pando85/passless/tree/v0.6.0) - 2025-12-02

### Added

- Add client commands ([f990e1c](https://github.com/pando85/passless/commit/f990e1c9eceade3c6ecc7825b6f1ddaa62e63191))

### Fixed

- Increase performance with lazy evaluation for client device filtering ([45fe73c](https://github.com/pando85/passless/commit/45fe73cdb993137361a28273409893a57c0e211f))

## [v0.5.4](https://github.com/pando85/passless/tree/v0.5.4) - 2025-12-02

### Added

- Shutdown immediately when pressing ctrl+c twice ([429dcc1](https://github.com/pando85/passless/commit/429dcc13e440c871491ffaf37a29f918d7678bf3))

### Build

- deps: Update soft-fido2 to version 0.5.0 ([87c1e67](https://github.com/pando85/passless/commit/87c1e6759f3b37444dc13ddf764dd36063d3168c))

## [v0.5.3](https://github.com/pando85/passless/tree/v0.5.3) - 2025-12-01

### Fixed

- Enable pinUvAuthToken in authenticator ([c91d9ce](https://github.com/pando85/passless/commit/c91d9ceb0c09428c4f625725bac244fbee6b57b2))

### Build

- deps: Update soft-fido2 to version 0.4.3 ([fbbe89f](https://github.com/pando85/passless/commit/fbbe89fcd2260d9dba08a64a18bff4e79a6de769))
- deps: Update soft-fido2 to version 0.4.4 ([ed87dc5](https://github.com/pando85/passless/commit/ed87dc54fd701b4d6a06c48cfff310081b775d6a))

## [v0.5.2](https://github.com/pando85/passless/tree/v0.5.2) - 2025-11-30

### Fixed

- Disable pin Uv auth token ([cc36f08](https://github.com/pando85/passless/commit/cc36f088cbde63a70117f16425270ba5df4b1a76))

## [v0.5.1](https://github.com/pando85/passless/tree/v0.5.1) - 2025-11-30

### Fixed

- Downgrade soft-fido2 to 0.3.2 ([158d880](https://github.com/pando85/passless/commit/158d8805016f5b4c3f59fbd1c717729cd1fe7713))

## [v0.5.0](https://github.com/pando85/passless/tree/v0.5.0) - 2025-11-29

### Fixed

- config: Change default backend to pass ([9d3c048](https://github.com/pando85/passless/commit/9d3c048005c6052c59e9147b629b74dc4c2adc68))
  - **BREAKING**: Default backend is now `pass`.
- Enable pinUvAuthToken ([787101e](https://github.com/pando85/passless/commit/787101e4821cbf35471b9b4eddcd875c30fe34af))

### Build

- deps: Update soft-fido2 to version 0.4.0 ([85d889b](https://github.com/pando85/passless/commit/85d889b8ef6ae87dcb224d3604264e37371f013e))

## [v0.4.2](https://github.com/pando85/passless/tree/v0.4.2) - 2025-11-27

### Fixed

- Replace more bytes prints by credentials ID strings ([7d0da28](https://github.com/pando85/passless/commit/7d0da28f072dd9a65c740439a6267929386614a8))

### Documentation

- Add permanent uhid config to error message ([7666aef](https://github.com/pando85/passless/commit/7666aef5c574b934ac974f30d950426fbdd0cf72))
- Add logo ([9e24da4](https://github.com/pando85/passless/commit/9e24da4720c6d315e72ff3e3750867a0cd938881))
- Resize logo ([08239bf](https://github.com/pando85/passless/commit/08239bfa14cc19810a3da758be5d0644cb6131ce))
- Add white background to the logo ([31b2de1](https://github.com/pando85/passless/commit/31b2de16c32cb6b399893928e42703b9dc96636d))
- Round edges to the logo ([cdc4e0c](https://github.com/pando85/passless/commit/cdc4e0c5427df34c48606012acb4d9d9fe082516))

### Build

- deps: Update soft-fido2 to version 0.3.2 ([e901cbd](https://github.com/pando85/passless/commit/e901cbdfd11b9a508ac85c30dd70bfa62700d2c6))

## [v0.4.1](https://github.com/pando85/passless/tree/v0.4.1) - 2025-11-26

### Fixed

- Add `uhid` module to modules load on install ([a307a90](https://github.com/pando85/passless/commit/a307a90ce6666af7711d5508b43e7ffc96eacb11))
- Show credentials ID as string instead of bytes ([c08b621](https://github.com/pando85/passless/commit/c08b6213b7f5a0c900e227385b03d7eea6c59ee9))

### Documentation

- Add note about sandboxed browsers and PassKeez acknowledgements ([b7964e5](https://github.com/pando85/passless/commit/b7964e5a8ce5213e6d137195452db1986b1cf453))

## [v0.4.0](https://github.com/pando85/passless/tree/v0.4.0) - 2025-11-24

### Added

- Add memory security hardening with zeroizing and mlock probe ([afefc1d](https://github.com/pando85/passless/commit/afefc1d233246e10ab61180fcc20301379c56827))
- Disable mlockall option in flavor of the new mlock just sensitive data ([2247b01](https://github.com/pando85/passless/commit/2247b01fde0a762b4db0681e400e99fd28906f86))
  - **BREAKING**: config `use_mlock` changed to `check_mlock`.

### Fixed

- Force shutdown after 5s trying graceful shutdown ([1646b58](https://github.com/pando85/passless/commit/1646b58204260f48b433d097c0c269de3116239b))
- Use indexes to get metadata from credentials ([1662323](https://github.com/pando85/passless/commit/1662323fd887b3175ac7fe545e00636d8f5da59f))

### Build

- deps: Update soft-fido2 to version 0.3.0 ([cc704e6](https://github.com/pando85/passless/commit/cc704e6839c4f1fce2ae4fad62db43df3a4a8310))
- deps: Update soft-fido2 to version 0.3.1 ([d195555](https://github.com/pando85/passless/commit/d195555a052363ae01869b004995f5c3499cb921))
  - **BREAKING**: The `pass` backend now uses binary credential storage
format instead of JSON. Existing password stores must be recreated as
no migration path is provided. We don't expect more breaking changes
like this in the future. We don't offer a migration mechanism because
probably there are no users but in the future we will offer a way if
this is needed.

### Refactor

- Fix import order according to style ([dc9c479](https://github.com/pando85/passless/commit/dc9c4798a22f0258278fbe1d600a98aa26ecdead))
- Deprecate example for testing config ([960272c](https://github.com/pando85/passless/commit/960272c950040a1e909c0fa771d503bd27a240e7))

## [v0.3.3](https://github.com/pando85/passless/tree/v0.3.3) - 2025-11-23

### Fixed

- Change systemd dependency from `network` to `network-online` ([61989b6](https://github.com/pando85/passless/commit/61989b62a77f150eb285227769e00fca7815ff3d))
- Add completions programatically, refactor core in a new crate ([c768792](https://github.com/pando85/passless/commit/c76879205a7ee3d4dfa5f39ef3cfb3f610309661))

### Documentation

- Update changelog with breaking changes for 0.3.0 ([cff653b](https://github.com/pando85/passless/commit/cff653b81b02ac2b53ff43136d8c6e622d34cb3e))

## [v0.3.2](https://github.com/pando85/passless/tree/v0.3.2) - 2025-11-23

### Fixed

- Add passless-config-doc as a member of the workspace ([6046462](https://github.com/pando85/passless/commit/6046462cbf4f297749c7143a69fd4e12104a697f))
- Publish whole workspace ([7d3a029](https://github.com/pando85/passless/commit/7d3a0298e6880a047783d854c31947f7acd6a424))

## [v0.3.1](https://github.com/pando85/passless/tree/v0.3.1) - 2025-11-23

### Fixed

- Add passless-config-doc as a member of the workspace ([6046462](https://github.com/pando85/passless/commit/6046462cbf4f297749c7143a69fd4e12104a697f))

## [v0.3.0](https://github.com/pando85/passless/tree/v0.3.0) - 2025-11-23

### Added

- Add prompt when initializing local or tpm backends ([5ca3420](https://github.com/pando85/passless/commit/5ca3420f9a241707cf5495352d65d992a92245bc))
- Add shell completions and PKGBUILD ([ece791f](https://github.com/pando85/passless/commit/ece791f124f3607c97e713e4cbb048e5e8af9d29))
- Integrate shell completions into PKGBUILD templates ([1e1c2d4](https://github.com/pando85/passless/commit/1e1c2d4b53021e92ddac0776ea002485462da729))

### Fixed

- security: Improve error handling for memory locking and update logging level ([adfb1e1](https://github.com/pando85/passless/commit/adfb1e12577efb06cba5e5cee46506403a8277cb))
- Add network as a requirement for systemd service ([843a3d4](https://github.com/pando85/passless/commit/843a3d405da4f4bc10a54a797237b3e205ad3008))
- Gracefull shutdown when Ctrl+C press ([060d485](https://github.com/pando85/passless/commit/060d485ed81f32de7b13e9497f348a2454fe6ea6))
- Change default local backend path ([821944a](https://github.com/pando85/passless/commit/821944a1832f9d78b598b524e4c3c73a84393fca))
  - **BREAKING**: Default local backend from `$XDG_DATA_HOME/passless`
    to `$XDG_DATA_HOME/passless/local`

### Documentation

- Add docs comments to programmatic config generation ([1be6161](https://github.com/pando85/passless/commit/1be6161b326bf3471e9fde06f8cfea24724e12cc))

### Build

- deps: Update soft-fido2 to version 0.2.1 ([bc2c3da](https://github.com/pando85/passless/commit/bc2c3da7dcd228a8162b7734d47bf37a66625415))

### Refactor

- Simplify config and CLI parsing using clap-serde-derive ([04d51b0](https://github.com/pando85/passless/commit/04d51b085bf963b6c0b147046214110946367f0a))
  - **BREAKING**: CLI flag renamed from `--config` to `--config-file`.

### Testing

- Create dirs for e2e and unit tests ([f46934d](https://github.com/pando85/passless/commit/f46934dcecbcd6665022dea36e94169e572985d2))
- Check commit message in pre-commit ([df23f52](https://github.com/pando85/passless/commit/df23f52770ebbeee01ae8cd843b87f5a279df4e1))

## [v0.2.0](https://github.com/pando85/passless/tree/v0.2.0) - 2025-11-22

### Added

- Switch to soft-fido2 crate and deprecate keylib ([f41e59b](https://github.com/pando85/passless/commit/f41e59baaa60b5e0e2ccea43749d840f40636c8f))
- Support constant signature counter ([805aa24](https://github.com/pando85/passless/commit/805aa2413a0718178f808584ebb504fe978a1c9f))
  - **BREAKING**: Move user_verification config section into security.
Check new config file for migration.

### Fixed

- Use credential ID bytes directly ([cb562e6](https://github.com/pando85/passless/commit/cb562e6d5840caca32112b2c79b96aa83561c63c))
  - **BREAKING**: Local storage use cred ID instead of user ID for
generating file path.
- Write credentials without initializen sign_count and created ([57b3d36](https://github.com/pando85/passless/commit/57b3d367b683c5ea8adf3baa3e80ecc341e9e159))
- Clean cache when updating credential ([faf63ca](https://github.com/pando85/passless/commit/faf63ca8fb6b24d6055003a30b135307df44ba35))
- Remove init pass question related to git init ([7d05d9f](https://github.com/pando85/passless/commit/7d05d9f1b97e598fe03b12b4c5da2504ef04e4ec))

### Documentation

- Fix build status branch name ([73f29e8](https://github.com/pando85/passless/commit/73f29e8a58965e8a78bf7e14349af260bdbbdb0f))
- Fix rust-keylib link ([49dfe35](https://github.com/pando85/passless/commit/49dfe356d29473105cb8866a7995f2d9e091b795))
- Add temporal logo ([57ea1fe](https://github.com/pando85/passless/commit/57ea1fe7d338886868d24da714394de948839d06))

### Build

- deps: Change to soft-fido2 from crates.io ([9c45b02](https://github.com/pando85/passless/commit/9c45b02cf405fa5c361d283646fca0f2636ce38d))

### Refactor

- config: Use type-state pattern to centralize configuration ([1dd798b](https://github.com/pando85/passless/commit/1dd798b19d54a95e2384bdf9fcd87ceddd99d359))

### Testing

- Fix e2e client code and show authenticator logs when fails ([7836c69](https://github.com/pando85/passless/commit/7836c69064d19643b151d17a81262788e530078a))

## [v0.1.0](https://github.com/pando85/passless/tree/v0.1.0) - 2025-11-19

### Added

- tpm: Implement indexing and lazy loading for credentials ([bbdef79](https://github.com/pando85/passless/commit/bbdef79c7210db5e96bf322b5efa6f505f4e3766))
- Add password-store initialization with desktop notifications ([06aeeea](https://github.com/pando85/passless/commit/06aeeead7569f9ec44996b360777af3152c454a9))
- Add TPM backend implementation ([bc0deff](https://github.com/pando85/passless/commit/bc0deff91b3ce81a931b45ab74948d902e9b6c15))

### Fixed

- ci: Add `libtss2-dev` dependency to actions workflows ([a93b3ab](https://github.com/pando85/passless/commit/a93b3abd0b720bc600218d0109d5ae154c245d3a))
- Resolve clippy warnings and compilation errors in E2E tests ([e40e082](https://github.com/pando85/passless/commit/e40e08234fd56dac80398501a2686b5ddd6198c2))
- Prevent swtpm zombie processes in E2E tests and use TCP connection ([d9a51c3](https://github.com/pando85/passless/commit/d9a51c3706a894b6292d3def18ab1612e0529691))

### Documentation

- Update README ([7b3b5e6](https://github.com/pando85/passless/commit/7b3b5e678b0044425c5e149744dd7c21fe0e2086))

### Refactor

- Extract shared indexing and caching to common module ([59d34ef](https://github.com/pando85/passless/commit/59d34ef981333a58315c928a2107f2dc0718a0e1))
- Remove unused SharedHarness and apply cargo fmt ([21ea2ef](https://github.com/pando85/passless/commit/21ea2ef6c6f420186dac2bc728de66018904f7e2))

### Testing

- Refactor E2E tests with programmatic backend management ([b9c2792](https://github.com/pando85/passless/commit/b9c2792898b0dc69a1ed55be05c2c0b15501e2ca))

## [v0.0.5](https://github.com/pando85/passless/tree/v0.0.5) - 2025-11-17

### Added

- Add capability setup for memory locking ([c540805](https://github.com/pando85/passless/commit/c540805d450ca2a5a0ab10d875b5330c677e202b))
- Add configurable user verification for registration and authentication ([1a5402e](https://github.com/pando85/passless/commit/1a5402ef4cd342982eeeec0e23e1340dac144fba))

### Documentation

- Add create config to post install instructions ([696dfc2](https://github.com/pando85/passless/commit/696dfc27df38b7d7e18ef468c18b31473f77b685))
- Add security disclaimer ([790e043](https://github.com/pando85/passless/commit/790e043f16cbd1cd1d1a6f49bd5be916c498d3dc))

### Build

- ci: Add pasless.install to AUR publish action ([3c319ca](https://github.com/pando85/passless/commit/3c319ca6889551be1873ae1af980cc5a04169aac))
- systemd: Tune systemd service hardering ([37bf3fe](https://github.com/pando85/passless/commit/37bf3feb94f03b5f1ea2f4244f1d40fa7de0253f))

## [v0.0.4](https://github.com/pando85/passless/tree/v0.0.4) - 2025-11-17

### Build

- aur: Add passless.install to `generate-pkgbuild.rh` ([6bec7a4](https://github.com/pando85/passless/commit/6bec7a47294a008c16f67a4b57bdba81ffb46768))

## [v0.0.3](https://github.com/pando85/passless/tree/v0.0.3) - 2025-11-17

### Build

- deps: Update keylib to 0.2.3 ([e5a3782](https://github.com/pando85/passless/commit/e5a3782a694c5c79a57eae5a4c6af65a7972a107))

## [v0.0.2](https://github.com/pando85/passless/tree/v0.0.2) - 2025-11-17

### Added

- Add systemd service, udev rules and sysusers and fix AUR ([921e390](https://github.com/pando85/passless/commit/921e390e47cc560e4ed1c2697a00111bef929dec))

### Fixed

- Make clippy happy ([7b91c87](https://github.com/pando85/passless/commit/7b91c879b744e831c8e2fbc1845eb6d526acb6a6))

### Documentation

- Add description and features to README ([d2a5b98](https://github.com/pando85/passless/commit/d2a5b98de1923dd02d07c12da04d833a843527f6))
- Update changelog with initial release ([2456c07](https://github.com/pando85/passless/commit/2456c07fa2d9a430633b679698fdc388df20b13a))

### Build

- ci: Add arm64 release ([458f501](https://github.com/pando85/passless/commit/458f5016352f895224791231a4555fe6dce74927))
- deps: Update keylib to 0.2.2 ([9de0393](https://github.com/pando85/passless/commit/9de039394d56cb9ca528bdc3780c05502c5b9f1e))
- Rename package to passless-rs ([871dd05](https://github.com/pando85/passless/commit/871dd057cab1598dfda3e80258c50852fecef9d5))

### Refactor

- Flatten config structure for improved TOML serialization ([2e9787a](https://github.com/pando85/passless/commit/2e9787ae70ad3a5c66fb61f57d058847d91aadfc))

## [v0.0.1](https://github.com/pando85/passless/tree/v0.0.1) - 2025-11-17

### Added

- Add systemd service, udev rules and sysusers and fix AUR ([921e390](https://github.com/pando85/passless/commit/921e390e47cc560e4ed1c2697a00111bef929dec))

### Fixed

- Make clippy happy ([7b91c87](https://github.com/pando85/passless/commit/7b91c879b744e831c8e2fbc1845eb6d526acb6a6))

### Documentation

- Add description and features to README ([d2a5b98](https://github.com/pando85/passless/commit/d2a5b98de1923dd02d07c12da04d833a843527f6))
- Update changelog with initial release ([2456c07](https://github.com/pando85/passless/commit/2456c07fa2d9a430633b679698fdc388df20b13a))

### Build

- ci: Add arm64 release ([458f501](https://github.com/pando85/passless/commit/458f5016352f895224791231a4555fe6dce74927))
- Rename package to passless-rs ([871dd05](https://github.com/pando85/passless/commit/871dd057cab1598dfda3e80258c50852fecef9d5))

### Refactor

- Flatten config structure for improved TOML serialization ([2e9787a](https://github.com/pando85/passless/commit/2e9787ae70ad3a5c66fb61f57d058847d91aadfc))

## [v0.0.0](https://github.com/pando85/passless/tree/v0.0.0) - 2025-11-17

### Added

- Add systemd service, udev rules and sysusers and fix AUR ([921e390](https://github.com/pando85/passless/commit/921e390e47cc560e4ed1c2697a00111bef929dec))

### Fixed

- Make clippy happy ([7b91c87](https://github.com/pando85/passless/commit/7b91c879b744e831c8e2fbc1845eb6d526acb6a6))

### Documentation

- Add description and features to README ([d2a5b98](https://github.com/pando85/passless/commit/d2a5b98de1923dd02d07c12da04d833a843527f6))
- Update changelog with initial release ([2456c07](https://github.com/pando85/passless/commit/2456c07fa2d9a430633b679698fdc388df20b13a))

### Build

- ci: Add arm64 release ([458f501](https://github.com/pando85/passless/commit/458f5016352f895224791231a4555fe6dce74927))
- Rename package to passless-rs ([871dd05](https://github.com/pando85/passless/commit/871dd057cab1598dfda3e80258c50852fecef9d5))

### Refactor

- Flatten config structure for improved TOML serialization ([2e9787a](https://github.com/pando85/passless/commit/2e9787ae70ad3a5c66fb61f57d058847d91aadfc))

## [v0.0.0](https://github.com/pando85/passless/tree/v0.0.0) - 2025-11-17

Initial release.
