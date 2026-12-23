# Metrics

`raa-gateway` can count what it does for [Prometheus](https://prometheus.io/). It is off by default.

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
| `raa_gateway_session_starts_total` | `outcome` | `ok`, or why it failed: `unlock_failed` (the user's Vault store), `spawn_failed`, `error`, `wrapper_exited`, `response_too_large` |
| `raa_gateway_session_ends_total` | `reason` | `deleted` by the client, `idle_timeout`, `replaced` by a newer one, `token_revoked`, `wrapper_exited`, `initialize_failed`, `gateway_shutdown` |
| `raa_gateway_requests_total` | `outcome` | `ok`, `tool_error` (the tool said so, such as for a missing element), `error`, `wrapper_exited`, `response_too_large` |
| `raa_gateway_request_duration_seconds` | `method` | Histogram, by MCP method; `initialize` starts the session |
| `raa_gateway_refusals_total` | `reason` | Refused although the token is valid: `session_limit`, `gateway_session_limit`, `refused` (tool or argument), `url_refused`, `method_not_allowed` and others of the audit |
| `raa_gateway_auth_failures_total` | `reason` | `unauthorized` (a wrong token), `no_credentials` (often a client that looks for how to log in), or why an access token was refused |
| `raa_gateway_auth_backoffs_total` | `outcome` | `blocked`: a client must wait after wrong tokens. `throttled`: it came back before that |
| `raa_gateway_http_responses_total` | `code` | Every answer at `/mcp`, also to clients that did not wait for it. 404: a session that has ended, or was another pod's |
| `raa_gateway_audit_dropped_total` | | Audit records that [standard output](security.md#the-audit-on-standard-output) did not take. Only with `audit_stdout` |

A series with a label appears the first time that it counts something. All start at zero with the process.

Worth an alert:

```promql
# No room for more sessions
raa_gateway_sessions >= raa_gateway_sessions_limit
# Sessions do not start
sum by (outcome) (rate(raa_gateway_session_starts_total{outcome!="ok"}[10m])) > 0
# Somebody tries tokens
rate(raa_gateway_auth_backoffs_total{outcome="blocked"}[10m]) > 0
# The log collector misses audit records
increase(raa_gateway_audit_dropped_total[1h]) > 0
```
