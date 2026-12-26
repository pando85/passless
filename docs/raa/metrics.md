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
| `raa_gateway_temp_volume_used_bytes`, `raa_gateway_temp_volume_size_bytes` | | The volume with the [temporary files of the MCP servers](security.md#temporary-files), `/tmp` in the container |
| `raa_gateway_sessions_limit` | | `max_sessions`: at this number, new sessions get 503 |
| `raa_gateway_draining_seconds` | | How long a gateway that stops has let its sessions go on (`drain_timeout`); 0 if it is not draining. What happens in its last seconds is only in the audit, as nobody reads its numbers any more |
| `raa_gateway_session_starts_total` | `outcome` | `ok`, or why it failed: `unlock_failed` (the user's Vault store), `spawn_failed`, `error`, `timeout` (no answer to `initialize` in 120 seconds), `wrapper_exited`, `response_too_large` |
| `raa_gateway_session_ends_total` | `reason` | `deleted` by the client, `idle_timeout`, `replaced` by a newer one, `token_revoked`, `wrapper_exited`, `initialize_failed`, `drained` (idle while the gateway drained), `gateway_shutdown` (cut off), `abandoned` (whoever asked for the browser was gone), `access_changed` (its user was blocked or removed, or has another profile now), `tools_listed` (only opened to read the list of tools) |
| `raa_gateway_requests_total` | `outcome` | `ok`, `tool_error` (the tool said so, such as for a missing element), `error`, `wrapper_exited`, `response_too_large`. `result_unknown`: another gateway broke off |
| `raa_gateway_request_duration_seconds` | `method` | Histogram, by MCP method; `initialize` starts the session |
| `raa_gateway_refusals_total` | `reason` | Refused although the token is valid: `session_limit`, `start_limit` (the user [started too many](../../tools/raa-gateway/README.md#sessions)), `gateway_session_limit`, `gateway_stopping` (it drains; the session may have opened on another gateway), `refused` (tool or argument), `url_refused`, `lookup_limit` (too many sites looked up at once), `method_not_allowed`, `cancelled` (the client left before the call's turn), `repeated` (a call that was carried out, but whose answer was lost) and others of the audit |
| `raa_gateway_auth_failures_total` | `reason` | `unauthorized` (a wrong token), `no_credentials` (often a client that looks for how to log in), or why an access token was refused |
| `raa_gateway_auth_backoffs_total` | `outcome` | `blocked`: a client must wait after wrong tokens. `throttled`: it came back before that |
| `raa_gateway_http_responses_total` | `code` | Every answer at `/mcp`, also to clients that did not wait for it. 404: a session that has ended, or was another pod's. With [several gateways](../../tools/raa-gateway/README.md#several-gateways) it counts where the client asked, and the rest of the table where the session is. A call whose client had gone (`given_up` below) counts as 502 there, although the other gateway may finish it with 200 |
| `raa_gateway_forwards_total` | `outcome` | Requests sent on to other gateways. `answered`, `refused` (with a reason that the other one gave), `not_sent` (it cannot be reached), `busy` (the user has too many on their way), `overloaded` (this gateway has), `lost` (it broke off, or took too long), `too_large` (its answer), `given_up` (the client had gone). Only with several gateways |
| `raa_gateway_sync_requests_total` | `outcome` | [Passkeys from the users' own passless](../../tools/raa-gateway/README.md#passkeys-from-the-users-own-passless): requests that the daemon was asked for. `ok`, `created`, `updated`, `unchanged`, `deleted`, or the name of the error. Those refused before that are in the two rows for refusals |
| `raa_gateway_audit_deleted_total` | | Records that were deleted with the oldest file of the gateway's audit (`audit_max_bytes`). Only a [log collector](security.md#the-audit-on-standard-output) still has them |
| `raa_gateway_audit_failures_total` | | Records that could not be written to its file, for example because the disk is full. Requests go on |
| `raa_gateway_config_applied` | | 0: the gateway refused its [changed file](../../tools/raa-gateway/README.md#changing-users-without-a-restart), or cannot read it. The users and rules from before stay in force. Only with `reload_on_change` |
| `raa_gateway_removed_users_with_access` | | Users and rules that would lose their access, or change their profile, with such a refused file. The gateway's log names them. If the file cannot be read, the number from before stays |
| `raa_gateway_audit_dropped_total` | | Audit records that [standard output](security.md#the-audit-on-standard-output) did not take. Only with `audit_stdout` |

The daemon's numbers, which the gateway asks for:

| Metric | Labels | |
| --- | --- | --- |
| `passless_up` | | 0: no daemon gives its numbers, and the rest of this table is missing |
| `passless_ceremonies_total` | `action`, `result` | `authenticate` or `register`. `success`, `replay_served` (the same request twice), `denied` by policy, `aborted` by the browser, `revoked`, `timeout`, `busy` (a limit), `error`. Not counted once `passless_audit_works` is 0: the daemon then refuses all |
| `passless_storage_operations_total` | `operation`, `result` | What ceremonies did in the credential storage: `find` the passkeys that a sign-in may use (`ok` also if there are none), `read` the one it uses, `count` (store its next signature counter), `create`. `ok` or `error` |
| `passless_storage_operations_seconds_total` | `operation` | The time that took: divide by the number for the average |
| `passless_vault_requests_total` | `operation`, `result` | Requests to Vault: `login`, `revoke` (the token), `list`, `read`, `write`, `delete`. `ok`, `not_found` (also a user without passkeys), `refused`, `conflict` (somebody else wrote first), `unavailable`, `invalid` |
| `passless_vault_requests_seconds_total` | `operation` | The time they took |
| `passless_sign_count_conflicts_total` | | Signature counters that another daemon with the same store took first, so that this one tried the next |
| `passless_browser_starts_total` | | Browsers started |
| `passless_browser_start_failures_total` | | Starts that failed: the browser did not run (the number above leaves it out), or was not ready in time |
| `passless_browser_crashes_total` | | Browsers that exited by themselves |
| `passless_browsers_over_limit_total` | | Browsers that were ended because their profile took more than `browser_profile_mib` |
| `passless_browsers` | | Browsers that run now |
| `passless_browser_memory_bytes` | | The memory of all of them, without what their processes share: less than Kubernetes counts for the container, but only of the browsers |
| `passless_profile_volume_used_bytes`, `passless_profile_volume_size_bytes` | | The volume with the browsers' profiles, `/run/passless` in the container. If profiles are on several, the fullest one |
| `passless_audit_works` | | 0: a record could not be written. The daemon then signs nothing until it is restarted |
| `passless_config_applied` | | 0: the daemon refused its [changed configuration file](../agents/configuration.md#policy-reload), or cannot read it. The rules from before stay in force. 1 says nothing about settings outside `[agents]`, which count at the next start. Only with `reload_on_change` |
| `passless_removed_profiles_with_access` | | Profiles that such a refused file no longer has: their agents keep their access until the daemon restarts. The daemon's log names them. In the Helm chart, the pods are being replaced in this case |
| `passless_audit_size_bytes` | | What the files of the daemon's audit take |
| `passless_audit_deleted_total` | `reason` | Records that were deleted with the oldest file. `limit`: the audit had [the size that it may have](../agents/audit.md#deleting-old-records). `disk_full`: something else took the space |
| `passless_quota_refusals_total` | `quota` | Requests of users who have used up [their quota](../agents/audit.md#a-quota-for-each-user). `audit`: something new could not begin. `audit_refusals`: a refusal was only counted. The log and the audit name them |
| `passless_audit_dropped_total` | | As above, for the daemon's audit |

A daemon that is busy may answer late: after 2 seconds a reader gets its last
numbers instead, if they are less than 90 seconds old. Otherwise `passless_up` is 0 and the other numbers of the
daemon are absent.

The gateway and the daemon may be of different versions, as during an update: a number that the gateway does not
know is left out, and a count that the daemon does not know is 0. A `result`, `operation` or `action` that the gateway
does not know makes `passless_up` 0, and so does a daemon from before these metrics.

A series with a label appears the first time that it counts something. Prometheus' `increase` does not see the first step
of a series that begins with it, so these are there at once: those of `raa_gateway_forwards_total`,
`passless_audit_deleted_total` and `passless_quota_refusals_total`, `blocked` of `raa_gateway_auth_backoffs_total`, the failures of
`raa_gateway_session_starts_total`, `error` of `passless_ceremonies_total`, and, after the first request to Vault, `refused`
and `unavailable` of `passless_vault_requests_total`. All start at zero with the process.

## Alerts and a dashboard

Both are in the Helm chart, and both are off by default:

```yaml
metrics:
  enabled: true
  serviceMonitor: {enabled: true, labels: {release: kube-prometheus-stack}}
  prometheusRule: {enabled: true, labels: {release: kube-prometheus-stack}}
  dashboard: {enabled: true}
```

In the diagram, look at what the chart brings and what must be there already: the Prometheus operator, and a Grafana that loads
dashboards from ConfigMaps, as that of `kube-prometheus-stack` does.

```mermaid
flowchart LR
    subgraph chart["From the chart"]
        sm["ServiceMonitor"]
        rule["PrometheusRule<br>17 alerts"]
        cm["ConfigMap<br>dashboard"]
        svc["Service :9090<br>all pods"]
    end
    subgraph yours["Yours"]
        prom["Prometheus"]
        am["Alertmanager"]
        graf["Grafana"]
    end
    sm -->|"where to read"| prom
    svc -->|"numbers"| prom
    rule -->|"when to tell"| prom
    prom -->|"alerts"| am
    prom -->|"queries"| graf
    cm -->|"found by its label"| graf
```

Like the metrics, neither names a user or a site: the audit does.

| Alert | It tells you |
| --- | --- |
| `PasslessRaaDown` (critical) | No pod answers |
| `PasslessPodDown` | One pod has not answered for 10 minutes. Others may still work |
| `PasslessDaemonDown` (critical) | A gateway has no daemon: agents in that pod cannot sign in |
| `PasslessAuditStopped` (critical) | A daemon could not write its audit, and signs nothing until it is restarted. Its log says why |
| `PasslessAuditDiskFull` (critical) | The disk was full, and the daemon deleted its oldest audit file for a new record. After two in 24 hours it stops: make room now |
| `PasslessConfigRefused` | A pod does not use its new rules, because they are wrong or it cannot read them. Those from before stay in force |
| `PasslessAuditDeleted` | The oldest audit records went, because the audit had its full size. They are lost if you do not collect the logs, and somebody may have caused it to hide something: [whose they were](security.md#the-audit-trail) |
| `PasslessAuditIncomplete` | Records could not be written to the gateway's file, or your log collector misses some |
| `PasslessRaaFull` | No room for more sessions for 10 minutes |
| `PasslessUserOverQuota` | A user or token starts too many sessions (the gateway's audit names them, with the outcome `start_limit`), or has used up [their part of the audit](../agents/audit.md#a-quota-for-each-user) |
| `PasslessManyRefusals` | More than 30 requests a minute of valid users or tokens refused for half an hour: an agent that repeats a refused call, or somebody who wants to fill the audit. The gateway's audit names them, also in the lines with `suppressed`. Expired tokens and a full gateway do not count |
| `PasslessSessionsFail`, `PasslessSignInsFail`, `PasslessVaultFails` | More than three sessions, sign-ins or requests to Vault failed |
| `PasslessProfileVolumeFull` | The volume with the browsers' profiles is more than 90 % full |
| `PasslessTempVolumeFull` | The volume with the temporary files is more than 90 % full |
| `PasslessBrowsersDoNotStart` | More than three browsers of a pod did not start within 15 minutes |
| `PasslessBrowsersCrash` | More than five browsers of a pod crashed in an hour, often for lack of memory |
| `PasslessTokensTried` | A client sent so many wrong tokens that it has to wait |
| `PasslessPodsLoseRequests` | Pods do not reach each other |

**Without the operator,** give Prometheus [the file with the alerts](../../charts/passless-raa/files/alerts.yaml) as a rule file, and
name the job that reads the metrics `passless-raa-metrics`. The [dashboard](../../charts/passless-raa/files/dashboard.json) can be
imported in Grafana. It expects the labels `namespace`, `job` and `pod`, which you then have to add in Prometheus.
