# Agent audit

> **EXPERIMENTAL.** Agent mode is implemented but not yet validated for production use.

Agent events are hash-chained, owner-only, append-oriented JSONL records. The authoritative field
list is [ADR 0014 section 12](../decisions/0014-agent-delegation.md#12-audit); this page summarises it.

## Where and how

The directory is `agents.audit_path`. It must be protected from the agent (in a different-user
deployment it is) and must not overlap storage roots. `passless agent-admin profile check` and the
daemon's start-up diagnostics verify ownership and mode.

Audit gates credential use. Before any credential is created or used, the daemon appends and fsyncs a
reservation record; if that fails, the operation does not proceed. Every reservation is closed by
exactly one terminal record. A terminal write failure puts agent support into a degraded, fail-closed
state until an administrator repairs it; your own authenticator stays available. After a crash, the
next start closes open reservations from the newest two segments (`failure_class = abandoned`).

The log goes on in a new file (a segment, `audit-<number>.log`) every 64 MiB. Without a limit none is ever
deleted: watch the free space, because a full disk stops agent operations. With `agents.audit_max_mib`,
[old records are deleted](#deleting-old-records).

```bash
passless agent-admin audit status
passless agent-admin audit verify
passless agent-admin audit export --format json   # or csv
passless agent-admin audit verify-lines [FILE]... # lines that a log collector took: see below
```

`status` says how many records were written since the log began (`entry_count`) and, if some are no longer in the
files, how many (`deleted`). `verify` checks chain integrity across rotations. `export` prints a JSON
envelope with the entry count and the `path` of the export, `<audit_path>/audit-export-<unix time>.jsonl` (`.csv` for
`--format csv`); the entries are in that file, one JSON object per line. Exports hold no secrets, but
RP IDs, denials and timing are still sensitive account metadata.

### Deleting old records

`agents.audit_max_mib` limits what the files take together. Each is then at most an eighth of the limit (and at
most 64 MiB), and the oldest goes when the next one might not fit any more. The daemon first writes what it is going
to delete, as a record in the same chain:

```mermaid
sequenceDiagram
    participant D as passless daemon
    participant N as Newest file
    participant O as Oldest file
    D->>N: a record, for example policy.allow
    Note over D: The files might get larger than the limit
    D->>O: read and verify it: which records, of which profiles, from when
    D->>N: audit.delete, on disk
    D->>O: delete
    Note over N,O: The next file must follow from the last_hash in audit.delete
```

| Field of `audit.delete` | Meaning |
|---|---|
| `reason` | `limit`, or `disk_full`: there was no space for a record |
| `segment` | The number in the name of the deleted file |
| `first_sequence`, `last_sequence`, `first_time_ms`, `last_time_ms` | Which records, and from when |
| `profiles` | How many of them are of which `profile_id` and [`external_principal`](#external-principal), most first, at most 100. So whoever flooded the log is named, also among users who share a profile |
| `other_records` | Those of others, and those that name nobody |
| `in_all` | `profiles` and `other_records` for all records deleted so far, since `since_ms`. Who is listed there stays. With more than 100 names, those who came later are only counted in `other_records` |
| `last_hash`, `chain` | The hash of the last deleted record, and the name of the chain |

- **Nothing goes silently.** `verify`, `export` and the start of the daemon accept a log that begins later only if a
  record in it says that the file before was deleted and the hashes fit. A file that is missing for another reason is
  still an error. If the daemon ends between the record and the deletion, the next start deletes the file.
- **The deleted records are gone.** A user who makes many records can push out the older ones, their own and those of
  others, and in time also the first `audit.delete` records. The newest one still says in `in_all` how many were deleted of
  whom, but not what they did. [A quota for each user](#a-quota-for-each-user) prevents that, and records that are
  [collected elsewhere](#collected-lines) are safe from it. `verify-lines` accepts collected records that the files no longer have.
- **On a full disk** the daemon deletes the oldest file even below the limit and tries again. It keeps 256 KiB for
  the record about that, in `audit.reserve`. It never deletes the newest two files. If one deletion does not help, it
  deletes no more, and agent operations stop, as without a limit. Something else then takes the space, or a snapshot
  of the file system (btrfs, ZFS, LVM) still holds the deleted file. At most two files, a quarter of the
  log, go this way within 24 hours, also over restarts. If agent operations stop, make room and restart the daemon: its
  log says why it stopped.
- **An old file that cannot be deleted** is tried again after each record and at each start, and the log takes more than
  its limit until then. The daemon's log has the error.
- **An old file that is damaged** is not deleted, since nobody could say what was in it. Agent operations stop, and the
  daemon does not start again, as after any damage: see below.
- **Exports are not counted.** They stay in the directory until you delete them.
- **An older version does not start with a shortened log** (0.36.0 and before: `sequence gap: expected 0`). To
  go back to one, remove `audit_max_mib` from the configuration, which it does not know, and move the audit
  directory away first. Keep it: the daemon then begins a new chain.
- **An older version cannot export records that it does not know.** After going back from 0.38.0 to 0.37.1, agents sign in and
  `verify` passes, but `export` fails with `unknown variant` once the log has a `quota.reached` or `browser_lease.relay`
  record. Nothing is lost: 0.38.0 exports all of it again.

### A quota for each user

```toml
[agents.quota]
audit_mib_per_day = 8
```

limits what each user may write into the audit in a day. A user is the [external principal](#external-principal), or the
profile if there is none. The default is 0, no quota; the RAA image and the Helm chart set 8.

```mermaid
flowchart TB
    r["Something that will be recorded"] --> k{"What is it?"}
    k -->|"a session, browser, signature,<br/>sync or command begins"| f{"Any of the<br/>quota left?"}
    k -->|"it ends, or has a result"| w["Always recorded,<br/>and counts"]
    k -->|"a refusal"| q{"Did refusals take<br/>a quarter of it?"}
    f -->|yes| w
    f -->|no| n["Refused as busy, with the time to wait"]
    q -->|no| w
    q -->|yes| c["Only counted"]
    n --> t["quota.reached: at once, then<br/>once an hour with the number"]
    c --> t
```

- **It comes back evenly**, a day's quota in a day, not at midnight. 8 MiB are about 4000 sign-ins; whoever has used them
  up can sign in about 160 times an hour from then on.
- **Nothing happens without a record.** What has begun may end, and is recorded, even over the quota.
- **Refusals have a part of their own**, because a web page can cause them without the agent doing anything. So a page cannot
  use up the quota of its visitor.
- **What administrators do** counts for nobody, and neither do the daemon's own records.
- A restart does not reset it: the daemon adds up the last 24 hours of its files. A [policy
  reload](configuration.md#policy-reload) applies another value at once and ends no session.

| Field of `quota.reached` | Meaning |
|---|---|
| `external_principal`, `profile_id` | The user, and the profile of their last record |
| `quota` | `audit`: something could not begin. `audit_refusals`: refusals were only counted |
| `refused` | How many since the record before |
| `free_in` | Seconds until the quota allows something again |

`passless agent-admin quota` lists who has used how much, those with the most first.

### When the daemon refuses its log

At its start the daemon verifies the whole log. If a record is damaged or missing, or the log ends before the last record
that the daemon had confirmed (`audit.anchor`), it does not start, and its log says why. That also happens with a volume
that was restored from a copy made while the daemon was running, because the files in it are of different moments. Look
first whether somebody changed the files. Then stop the daemon and move the audit directory away: the next start begins a
new chain. Keep the old directory: the records in its files are JSON between binary data, which `strings` shows.

### Collected lines

`audit_stdout = true` (above the first `[table]` of `config.toml`), `--audit-stdout` or
`PASSLESS_AUDIT_STDOUT=true` also writes each record to the daemon's standard output, once the file has it,
for a log collector. The files stay authoritative: an output that blocks or fails delays no operation, and its
records are counted and dropped. The daemon's log is on standard error (or in the journal). A line, wrapped
here, is:

```json
{"audit":"daemon","pod":"raa-7d9f","chain":"5c1e0f…","sequence":42,"wall_time_ms":1796799599999,
 "monotonic_ms":81234,"previous_hash":"9a…","hash":"e0…","payload":"{\"v\":10,\"ts\":…}"}
```

`payload` is the exact record as a string, which the hash covers together with `sequence`, both times and
`previous_hash`. `chain` names the hash chain, which goes on after a restart with the same audit directory,
also in another pod. `pod` is `POD_NAME`, else the host name; the hash does not cover it, so nothing shows that
it was changed. A record too long for one line of 4096 bytes is
split: `part` of `parts`, each with a piece of the payload. In place of records that were dropped there is a
line with `dropped` (how many), `first_sequence` and `last_sequence`.

```bash
passless agent-admin --output plain audit verify-lines collected.log     # or standard input
```

It needs no daemon and no audit files, and takes the lines of several pods, in any order, repeated, among
other lines, and with a prefix such as a time. It exits with 0 only if nothing is altered and nothing is
missing between the first and the last record that the input tells of, in each chain:

| Result | Meaning (also in the output, in JSON as `notes`) |
|---|---|
| `ALTERED` | A record does not match its hash, does not follow from the one before, or exists twice with different content. Losing lines does not cause this. |
| `MISSING` | Records between others, or that the daemon reported as dropped, are not there, or not with all their parts. They were dropped by the daemon (it says how many of them it reported) or lost by the collector, or someone removed them: the lines alone cannot tell. The pod's files have them. |
| `start` | The input begins after the chain's first record. Normal when the collector no longer keeps older lines. Not an error. |
| `end` | If the last record is not the daemon's stop, the daemon still runs, or it ended without recording its stop, or its last lines are missing. SIGTERM and Ctrl+C record it; SIGKILL, a second Ctrl+C or a stop that takes over 5 seconds may not. **The lines cannot show that their tail is missing.** Compare the last sequence with `entry_count` of `passless agent-admin audit status` while the pod lives. Not an error. |

The hashes have no key. They show damage and careless changes, but whoever can write to the collector, or runs
code as the daemon's user, can forge a chain. What they do add: a chain that was already collected exposes a
later change of the pod's files.

### Exports

The export marks the words an agent wrote. A record with an `agent_note` (below) has
`"agent_supplied": ["agent_note"]` next to its `event` in the JSON export, and the CSV export's last
column, `agent_supplied`, names the field (it is empty for every other row). The records themselves,
and so the hash chain, are unchanged. Treat that text as untrusted: the daemon sanitizes it but does
not vouch for it.

Every record carries its schema version as `v`. This is version 15; readers accept every version
and a field added later is read as absent from an older record. Version 4 added `credential_scope`
and the wildcard registration reasons, version 5 the pre-request fields below, version 6 the
`headless` deny reason, version 7 `external_principal` and the `principal.launch` and
`principal.exit` records, version 8 the `sync.*` records, version 9 the revocation reason
`profile_over_limit`, version 10 `browser_cookies.read`, version 12 [`audit.delete`](#deleting-old-records), version 13
`browser_lease.relay`, version 14 [`quota.reached`](#a-quota-for-each-user), version 15 the reason `passkey_limit`. Version 11 is not in use yet.

## External principal

A principal session can carry an external principal: a label for a remote identity that the
administrative client asserted when it launched the session (`LaunchPrincipal`). A remote access
gateway sets it to `token:<token_id>` or `oidc:<issuer name>:<subject>` through `PASSLESS_AGENT_EXTERNAL_PRINCIPAL` (or
`--external-principal`) on `passless agent mcp playwright|chrome-devtools`, and every launch of the
wrapper, a relaunch included, asserts it. A label is 1 to 128 bytes of printable ASCII without spaces
and starts with a scheme and a `:`. Only the administrative interface accepts it; a principal
request that names one is refused as malformed.

Every record that belongs to such a session carries the label as the envelope field
`external_principal`, next to `v` and `ts`: its operation records, escalations, pre-approvals,
session grants, granted rules from its approvals, its browser lease records, interception records
and transport refusals, and its `principal.launch` and `principal.exit`. The field is absent from a
record that belongs to no session, or to a session launched without a label. The daemon records the
label as asserted: it is the gateway's word, authenticated only as far as the administrative socket
is (the daemon user). A browser shared across sessions (`browser_scope = "profile"`) keeps the label
of the session that launched it.

`passless agent-admin principals list` and `show` print the label of each session.

## Operation records

`policy.allow` (the reservation), `policy.deny`, `policy.replay_served` and `operation.terminal` carry
the same keys; keys that do not apply yet are `null`:

| Group | Fields |
|---|---|
| Identity | `session_id_hash`, `request_id`, `escalation_id`, `profile_id`, `mode`, `principal_relationship` |
| Policy state | `revocation_epoch`, `grant_epoch`, `rule` (`exact` or `*`), `grant_source` (`config` or `granted`), `decision`, `evidence_source` (`agent` or absent) |
| Request | `action`, `rp_id`, `origin`, `top_origin` (null on the proxy path), `cross_origin` |
| Credential | `credential_ref`, `credential_scope` (`pinned`, `discovered`, `registration_pinned`; null before the candidates are chosen), `selection_rule` (the selector, or `session-account` when an account the agent chose decided it), `backend` (`local`, `pass`, `tpm`, `vault`), `key_provider`, `counter_before`, `counter_after` |
| Approval | `approval_source` (schema 5): `ceremony` or `pre_request` for an operation that ran on an escalation approval or a pre-approval token, null when it ran on a rule or a grant |
| Outcome | `result` (`success`, `replay_served`, `denied`, `aborted`, `revoked`, `timeout`, `busy`, `error`), `failure_class` |

`credential_scope` says where the candidate credentials came from (schema version 4): `pinned` (the
profile's `credential_refs` at an exact rule), `discovered` (every credential of the site), or
`registration_pinned` (only the credentials the agent registered at that site, which is how a site
reached through `*` behaves once the agent has registered there). See
[Rules](rules.md#credential-selection).

`counter_before` is the signature counter when the operation was reserved, and `counter_after` the one that
was stored for the signature; if `result` is not `success`, it is used up. By default the counter follows the
clock: `counter_after` is the unix time in seconds, or one more than the stored counter if that is higher. So
the difference does not say how many sign-ins there were. With `signature_counter = "increment"` it is one,
or more if another daemon with the same store ([Vault](../raa/vault.md)) signed in with the passkey in between
or shortly before. See [Signature counter](../SIGNATURE_COUNTER.md).

A reservation and its terminal record share `request_id`. Evidence is always `agent`: agent-derived
UP and UV are never recorded, or described, as human interaction.

`policy.deny` and `policy.replay_served` also carry `reason` and `suppressed`. The reasons of a
registration at an unlisted site (`register = "request"` on the `*` rule) that was refused without a
prompt are `wildcard_registration_cap` (the profile holds `max_wildcard_registrations` such grants),
`wildcard_registration_rate` (`wildcard_registration_prompts_per_day` prompts already shown in the last
24 hours) and `wildcard_registration_cooldown` (a recent deny, timeout or repeated withdrawal started the
profile-wide cooldown). The reasons of a refused pre-request (see [Asking in advance](rules.md#asking-in-advance))
are `not_requestable` (the live rules do not resolve the action at the site to `request`, or this session
does not own the browser), `pre_request_rate_limited` (the session has a request pending or asked too
often) and `pre_request_not_enabled` (the profile does not list the action in `pre_request_actions`).
`passkey_limit` is a registration for a store that has 512 passkeys or more
([limit](rules.md#at-most-512-passkeys)).
`credential_unavailable` (result `error`) is a sign-in that failed because the passkey store did not answer or
could not read a passkey. With `credential_not_match` and `allow_credentials_mismatch` (result `denied`) the store
answered: it has no passkey that this sign-in may use, or several and no rule to choose one. `headless` is a
`request` (a ceremony or a pre-request) refused by an agents-only daemon, which has no human to ask and shows no
prompt (see [Agents-only daemon](operations.md#agents-only-daemon)). A page can loop a
refused request, so refusals are coalesced per session, RP, action and reason: the first 16 in a
60 second window are written in full, and the rest are counted. The count is written as one
`policy.deny` with `suppressed` set to the number of refusals it stands for (its `origin` fields are
null; an RP the session no longer tracks is named `unknown`). The count is written when the next
window starts, when it reaches 1024, and when the session is revoked or dropped. Every refusal is
either a record or part of a count. `suppressed` is null on every other record.

## Other records

- Escalation: `escalation.requested`, `approved`, `denied`, `expired` (`reason` = `timeout`, `aborted`
  or `server_lost`) and `revoked` (operator revocation or policy reload), each with `origin` and
  `rule`. A registration at an unlisted site has `action = "register"` and `rule = "*"`. Schema 5 adds
  `source` (`ceremony`: a page raised it; `pre_request`: the agent asked in advance),
  `principal_session_id_hash` (a hash of the principal session that asked, or that owns the page's
  browser; never the session ID) and `agent_note`. `origin` is null for a pre-request, which has no page.
  `agent_note` is the `--note` of `passless agent request-access` or the `note` of the MCP tool,
  sanitized (one line, no markup or control characters) and cut to 200 bytes. It is on the pre-request's
  `escalation.requested` record only (null on every other record); a pre-request that joins an
  escalation another request already raised gets its own `escalation.requested` record, with the
  same `escalation_id`, its own `principal_session_id_hash` and its note. The note is never shown in a prompt. It is
  agent-supplied text and is stored as it was sent, so a secret an agent puts there is in the log.
- Pre-approvals (schema 5): `pre_approval.issued` (with `ttl_secs`) when a `register` pre-request is
  approved before a ceremony claims it, `pre_approval.consumed` (with the `request_id` of the
  registration that used it) and `pre_approval.expired` with a `reason`: `ttl`, `session_end` (the
  principal session ended; a token capped by the session's own end is usually recorded this way),
  `lease_revoked`, `policy_reload` or `grant_revoked`. Each carries `escalation_id`, `profile_id`,
  `rp_id`, `rule` and `principal_session_id_hash`; a token is issued once and ends exactly once. It
  is usable only after `issued` is written: if that record cannot be written, no token exists and the
  agent is told `unavailable`. A registration that only replays an earlier one (same challenge) does not
  spend a token.
- Granted rules: `granted_rule.add` and `granted_rule.revoke`.
- Principal sessions (schema 7): `principal.launch` (`principal_session_id_hash`, `profile_id`, the
  `uid` it runs as) when a session starts, and `principal.exit` once when it ends, with `reason`
  (`exited`, `terminated`, `revoked`, `expired`, `profile_disabled`, `client_gone` or
  `daemon_shutdown`), `exit_code` and `signal` (null when not known). A session whose
  `principal.launch` cannot be written is not started.
- Browser sessions: `grant.request` and `grant.approve` (profile, principal, RP scope, TTL), and
  browser lease creation, expiry, revocation, exit and cleanup. `browser_lease.revoke` has a `reason`:
  `admin_revoked`, `principal_exit`, `policy_reload`, `daemon_shutdown`, `launch_failed`, `superseded`, or
  `profile_over_limit` (schema 9) for a browser whose profile took [more space than it
  may](configuration.md#the-space-of-a-browser).
- Sync (schema 8), for the passkeys that a user's own passless copies into a profile's store: `sync.put`
  (`result` = `created`, `updated`, `unchanged` or `unknown`), `sync.delete` (`deleted`, `missing` or
  `unknown`) and `sync.refused` (why), each with `profile_id`, `rp_id` and `credential_ref`. The last two
  are null if the request named no passkey. `external_principal` is whom the gateway named. `unknown`:
  the store did not confirm the change, or the daemon stopped meanwhile, so it may have been carried
  out; the client asks again, and the record of that request can then say `unchanged` or `missing`. A
  request that changed nothing because the store does not answer, or because the profile has another one in
  progress, writes no record. Of the same refusals of a profile within a minute only the first is recorded;
  `suppressed` in the next record says how many followed it. That number is lost if the daemon stops. While
  the audit cannot be written, the daemon changes nothing.
- An MCP server that gets a pipe-mode browser (schema 13): `browser_lease.relay`, with `lease_id`, `profile_id` and
  `principal_session_id_hash`. It is written once for each browser, before the daemon's
  [relay](browser-tools.md#pipe-mode) starts, and again if that start failed and is tried again. If it cannot be written,
  there is no relay. From then on, only commands that the daemon refuses are recorded (`browser_control.request`, the
  first 64). Since schema 13, a pipe-mode browser without this record was only driven with `browser-control`, where
  each command is a record.
- Cookies of a relayed browser (schema 10): `browser_cookies.read` each time the daemon is asked for the
  cookies of a site, which `passless_scrape` does in pipe mode ([Pipe mode](browser-tools.md#pipe-mode)).
  It has `principal_session_id_hash`, `profile_id`, `host` (null if the request held no web address) and
  `outcome`: `granted` (also when the browser had none), `refused` (by the site list, the rules or the
  session's state) or `error` (the browser did not answer). It holds no name or value of a cookie and no
  path. Cookies are handed out only after the record is written. In port mode the MCP wrapper reads them from the
  browser itself, so the daemon has no record of it.
- Daemon: start, stop, degraded state and recovery, including the human backend kind.
- Deleted records (schema 12): [`audit.delete`](#deleting-old-records).
- A used-up quota (schema 14): [`quota.reached`](#a-quota-for-each-user).

Request caps answered `busy` before a ceremony exists write no operation record.

## What is never recorded

Private keys, PINs, bearers, cookies, tokens, raw assertions or signatures, client-data hashes,
credential records and browser profile contents. CDP response bodies are never recorded either: they
may hold cookies and session state.

## Limits

The local hash chain is not an external trust anchor. Other users cannot write the files, and the chain
shows damage and careless edits, but root, and any program that runs as the daemon's user, can rewrite
local history. A deleted rotated file cannot be reconstructed. The same holds for
`audit.delete`: whoever can write the directory can forge one. A WebAuthn audit shows authentication, not
what the agent did inside the site afterwards.

## What to look for

Sign-ins to RPs outside the task; a `same-user` profile registering a credential (`rule = "*"` means a
site you had not listed, and `agent-admin grants list` shows each one with its `RULE`); repeated denials,
replays or budget exhaustion (a loop or a hostile page); escalations and their outcomes; whether the
site still holds a session after local teardown.
