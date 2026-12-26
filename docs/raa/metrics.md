# Metrics

`raa-gateway` can serve what it and the `passless` daemon beside it count, for
[Prometheus](https://prometheus.io/). It is off by default. All ports of RAA: [architecture](architecture.md#ports).

- **Helm chart:** `metrics.enabled: true` serves them at `/metrics` on port 9090 of the pod, in a Service of
  their own, `<release>-metrics`. With the Prometheus operator, also set `metrics.serviceMonitor.enabled: true`
  and the `labels` by which your Prometheus finds it. `networkPolicy.metricsFrom` limits who may read them. If it is
  empty while `networkPolicy.from` is set, nobody may.
- **Elsewhere:** `metrics_listen = "0.0.0.0:9090"` in `gateway.toml`, or `RAA_GATEWAY_METRICS_LISTEN`.

They need no token, so they have a port of their own: do not publish it, or whoever finds it sees how much the
gateway is used. A connection there gets one answer and is closed after 5 seconds at the latest. No metric names a
user, site, tool, token or session. The [audit](security.md#the-audit-trail) does.

| Metric | Labels | |
| --- | --- | --- |
| `raa_gateway_sessions` | | Live sessions, each a browser |
| `raa_gateway_sessions_limit` | | `max_sessions`: at this number, new sessions get 503 |
| `raa_gateway_draining_seconds` | | How long a gateway that stops has let its sessions go on (`drain_timeout`); 0 if it is not draining. What happens in its last seconds is only in the audit, as nobody reads its numbers any more |
| `raa_gateway_session_starts_total` | `outcome` | `ok`, or why it failed: `unlock_failed` (the user's Vault store), `spawn_failed`, `error`, `timeout` (no answer to `initialize` in 120 seconds), `wrapper_exited`, `response_too_large` |
| `raa_gateway_session_ends_total` | `reason` | `deleted` by the client, `idle_timeout`, `replaced` by a newer one, `token_revoked`, `wrapper_exited`, `initialize_failed`, `drained` (idle while the gateway drained), `gateway_shutdown` (cut off), `abandoned` (whoever asked for the browser was gone), `tools_listed` (only opened to read the list of tools) |
| `raa_gateway_requests_total` | `outcome` | `ok`, `tool_error` (the tool said so, such as for a missing element), `error`, `wrapper_exited`, `response_too_large`. `result_unknown`: another gateway broke off |
| `raa_gateway_request_duration_seconds` | `method` | Histogram, by MCP method; `initialize` starts the session |
| `raa_gateway_refusals_total` | `reason` | Refused although the token is valid: `session_limit`, `gateway_session_limit`, `gateway_stopping` (it drains; the session may have opened on another gateway), `refused` (tool or argument), `url_refused`, `lookup_limit` (too many sites looked up at once), `method_not_allowed`, `cancelled` (the client left before the call's turn), `repeated` (a call that was carried out, but whose answer was lost) and others of the audit |
| `raa_gateway_auth_failures_total` | `reason` | `unauthorized` (a wrong token), `no_credentials` (often a client that looks for how to log in), or why an access token was refused |
| `raa_gateway_auth_backoffs_total` | `outcome` | `blocked`: a client must wait after wrong tokens. `throttled`: it came back before that |
| `raa_gateway_http_responses_total` | `code` | Every answer at `/mcp`, also to clients that did not wait for it. 404: a session that has ended, or was another pod's. With [several gateways](../../tools/raa-gateway/README.md#several-gateways) it counts where the client asked, and the rest of the table where the session is. A call whose client had gone (`given_up` below) counts as 502 there, although the other gateway may finish it with 200 |
| `raa_gateway_forwards_total` | `outcome` | Requests sent on to other gateways. `answered`, `refused` (with a reason that the other one gave), `not_sent` (it cannot be reached), `busy` (the user has too many on their way), `overloaded` (this gateway has), `lost` (it broke off, or took too long), `too_large` (its answer), `given_up` (the client had gone). Only with several gateways |
| `raa_gateway_sync_requests_total` | `outcome` | [Passkeys from the users' own passless](../../tools/raa-gateway/README.md#passkeys-from-the-users-own-passless): requests that the daemon was asked for. `ok`, `created`, `updated`, `unchanged`, `deleted`, or the name of the error. Those refused before that are in the two rows for refusals |
| `raa_gateway_audit_dropped_total` | | Audit records that [standard output](security.md#the-audit-on-standard-output) did not take. Only with `audit_stdout` |

The daemon's numbers, which the gateway asks for:

| Metric | Labels | |
| --- | --- | --- |
| `passless_up` | | 0: no daemon gives its numbers, and the rest of this table is missing |
| `passless_ceremonies_total` | `action`, `result` | `authenticate` or `register`. `success`, `replay_served` (the same request twice), `denied` by policy, `aborted` by the browser, `revoked`, `timeout`, `busy` (a limit), `error` |
| `passless_storage_operations_total` | `operation`, `result` | What ceremonies did in the credential storage: `find` the passkeys that a sign-in may use (`ok` also if there are none), `read` the one it uses, `count` (store its next signature counter), `create`. `ok` or `error` |
| `passless_storage_operations_seconds_total` | `operation` | The time that took: divide by the number for the average |
| `passless_vault_requests_total` | `operation`, `result` | Requests to Vault: `login`, `revoke` (the token), `list`, `read`, `write`, `delete`. `ok`, `not_found` (also a user without passkeys), `refused`, `conflict` (somebody else wrote first), `unavailable`, `invalid` |
| `passless_vault_requests_seconds_total` | `operation` | The time they took |
| `passless_sign_count_conflicts_total` | | Signature counters that another daemon with the same store took first, so that this one tried the next |
| `passless_browser_starts_total` | | Browsers started |
| `passless_browser_start_failures_total` | | Starts that failed: the browser did not run (the number above leaves it out), or was not ready in time |
| `passless_browser_crashes_total` | | Browsers that exited by themselves |
| `passless_browser_slots` | `state` | [Browser slots](slots.md) that are connected: `free`, `used` by a session, or `cleaning` after one. Always all three. This row and the next three are absent if browsers do not run in slots |
| `passless_browser_slots_without_landlock` | | Those of the slots above where the kernel's Landlock is not active for sessions: it needs Linux 5.19 or newer. More than 0 means that [a part of the protection](slots.md#the-network) is missing |
| `passless_browser_slots_lost_total` | | Slots whose connection ended without notice: the container was killed, ran out of memory or does not answer. A slot that is stopped in the normal way does not count |
| `passless_browser_slot_refusals_total` | | Browsers that did not start because no slot was free or connected |
| `passless_audit_dropped_total` | | As above, for the daemon's audit |

A daemon that is busy may answer late: after 2 seconds a reader gets its last
numbers instead, if they are less than 90 seconds old. Otherwise `passless_up` is 0 and the other numbers of the
daemon are absent.

The gateway and the daemon may be of different versions, as during an update: a number that the gateway does not
know is left out, and one that the daemon does not know is 0. A `result`, `operation` or `action` that the gateway
does not know makes `passless_up` 0, and so does a daemon from before these metrics.

A series with a label appears the first time that it counts something, those of `raa_gateway_forwards_total` at once. All
start at zero with the process.

Worth an alert:

```promql
# No room for more sessions
raa_gateway_sessions >= raa_gateway_sessions_limit
# Sessions do not start
sum by (outcome) (rate(raa_gateway_session_starts_total{outcome!="ok"}[10m])) > 0
# Somebody tries tokens
rate(raa_gateway_auth_backoffs_total{outcome="blocked"}[10m]) > 0
# The log collector misses audit records
increase(raa_gateway_audit_dropped_total[1h]) > 0 or increase(passless_audit_dropped_total[1h]) > 0
# Vault fails
sum by (result) (rate(passless_vault_requests_total{result=~"refused|unavailable"}[10m])) > 0
# Sign-ins fail for a reason of passless
rate(passless_ceremonies_total{result="error"}[10m]) > 0
```
