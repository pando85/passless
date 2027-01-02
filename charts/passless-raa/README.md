# Passless RAA chart

A Helm chart for [Passless RAA](https://github.com/pando85/passless/blob/master/docs/raa/README.md):
remote AI agents sign in to websites with passkeys, through an authenticated MCP gateway, without ever
seeing a credential. One release serves several users, each with their own browser and passkeys.
How it works, with diagrams: [architecture](https://github.com/pando85/passless/blob/master/docs/raa/architecture.md).

Source code can be found here:

- https://github.com/pando85/passless/tree/master/charts/passless-raa
- https://github.com/pando85/passless

## Installation

```bash
kubectl create namespace passless-raa
# Encrypts the passkeys. Keep a copy outside the cluster: without it they are lost.
kubectl -n passless-raa create secret generic passless-raa \
  --from-literal=encryption-key="$(openssl rand -base64 32)"

helm install passless-raa oci://ghcr.io/pando85/helm-charts/passless-raa \
  --namespace passless-raa --wait --values values.yaml
```

A `values.yaml` for one user with a static token, who may use passkeys at one site:

```yaml
encryption:
  existingSecret: passless-raa
users:
  - name: alice
rules:
  - rpId: example.com
    authenticate: allow
    register: allow      # deny once the passkey exists
```

Without any rule, agents sign in at every site where the user has a passkey (`rpId: "*"`), but create none:
that needs a rule for the site.

The chart then prints how to create the token. Connect an agent as in
[clients](https://github.com/pando85/passless/blob/master/docs/raa/clients.md), and check the release with
`helm test passless-raa -n passless-raa`.

## Changing the rules

A `helm upgrade` replaces no pod if it changes nothing but

- the rules for sites, or
- who gets which profile: `blocked`, a user's subject, the claims in `oidc.rules` and `workloadIdentity`.

Kubernetes brings the new ConfigMap into the pods, and these put it in force by themselves, up to about two minutes later. In the
diagram, look at who is interrupted: only users for whom something became different, wider rules too.

```mermaid
flowchart LR
    up["helm upgrade"] --> what{"only rules<br/>and blocked?"}
    what -- no --> pod["new pods"]
    what -- yes --> cm["ConfigMap<br/>in the pods"]
    cm --> ok{"valid?"}
    ok -- no --> old["everything stays;<br/>log, metric, alert"]
    ok -- yes --> who{"for each user:<br/>what is new?"}
    who -- nothing --> on["nothing changes"]
    who -- "rules for sites" --> ends["browsers close; the next<br/>ones have the new rules"]
    who -- "blocked, or<br/>another profile" --> out["sessions end"]
```

- **Whose browser closes** loses its pages and sign-ins, not the MCP session.
- **The agent is told:** its next browser call says that the rules changed and that its pages and sign-ins are gone. The call
  after that opens the new browser.
- **To take something away at once,** do not wait for Kubernetes: a change of the pod makes it look immediately.

  ```bash
  kubectl -n passless-raa annotate pod --overwrite \
    -l app.kubernetes.io/instance=passless-raa,app.kubernetes.io/component=gateway rules="$(date +%s)"
  ```

- **Whoever may change the ConfigMap decides the rules of the running pods,** without another right in the cluster.
- **To end a user's access, block them,** in an upgrade of its own:

  ```yaml
  users:
    - {name: bob, subject: 9b7d3c44-..., blocked: true}
  ```

  Together with a change that replaces the pods, it waits for the new ones, and the user keeps the access until then.
- **Deleting a user** may not end their access at all: one of `oidc.rules` may match their token
  ([details](https://github.com/pando85/passless/blob/master/docs/raa/oidc.md#removing-a-user)). It also replaces the pods, as
  deleting an entry of `oidc.rules` does. Without `peers`
  their sessions end at once. With `peers` they have access until the last old pod is gone, and may get new browsers there:
  [how to end that at once](https://github.com/pando85/passless/blob/master/docs/raa/high-availability.md#removing-a-user-at-once).
- **A pod that such a change replaces** applies nothing of the upgrade while it still runs, also not its rules: it says
  `waits for the restart` in the log, with the names of the users who still have access. A pod that is being stopped keeps
  its users and rules as well.
- **If such an upgrade gets stuck** because the new pods do not become ready, the old pods keep their rules, and later
  upgrades do not reach them either, also not those that change only rules. The alert says so. Finish that upgrade or roll it back
  first. So give a rule that has to go at once an upgrade of its own.
- **`passless.reloadRules: false`** replaces the pods for this too.
- **With your own `existingConfigMap`,** set `reload_on_change = true` at the top of its `gateway.toml` and under `[agents]` in its
  `config.toml`. A profile that you remove there is out within the two minutes too. New profiles and other settings need
  `kubectl rollout restart`; until then nothing of a file with such a change applies, and an alert says so. **That counts for
  this file only:** what you change in the other one at the same time applies at once. To let both wait for the restart,
  write another text into `restart_id`, in both and next to `reload_on_change`, such as the date.

## Users of an identity provider, passkeys in Vault

Behind an MCP gateway such as [agentgateway](https://agentgateway.dev/), users log in with OAuth and the
gateway forwards their access tokens. See
[OIDC](https://github.com/pando85/passless/blob/master/docs/raa/oidc.md) and
[Vault](https://github.com/pando85/passless/blob/master/docs/raa/vault.md) for the other side of each.

```yaml
encryption:
  existingSecret: passless-raa
oidc:
  enabled: true
  issuer: https://idp.example.com/oauth2/openid/mcp
  audiences: [mcp]
  requiredScopes: [mcp_passless]
vault:                   # optional: without it, passkeys are on the volume
  enabled: true
  address: https://vault.example.com:8200
users:
  - name: alice
    subject: 5f0c1a2e-0000-0000-0000-000000000000   # the token's `sub`
  - name: bob
    subject: 9b7d3c44-0000-0000-0000-000000000000
rules:
  - rpId: example.com
    authenticate: allow
```

Without an MCP gateway in front, set `oidc.resource` to the public URL of the endpoint, for example
`https://raa.example.com/mcp`: clients then find the identity provider and
[sign in by themselves](https://github.com/pando85/passless/blob/master/docs/raa/oidc.md#clients-that-sign-in-by-themselves).
With one that exchanges its callers' tokens, set `oidc.soleAudience`, and
[only tokens for this server](https://github.com/pando85/passless/blob/master/docs/raa/oidc.md#which-audiences-are-accepted) are
accepted.

To give one profile, with the same passkeys, to a whole group, use
[`oidc.rules`](https://github.com/pando85/passless/blob/master/docs/raa/oidc.md#one-profile-for-a-group). Not together with
Vault:

```yaml
oidc:
  rules:
    - name: team
      claims:
        /realm_access/roles: [raa-staff, raa-admins]
      shared: true
```

Several entries may name the same profile. Sites for that profile only go into the `rules` of one of them: they belong
to the profile, whichever entry holds them, and so to everyone who gets it.

## Pods and CI jobs without a secret

`workloadIdentity` accepts the tokens that a Kubernetes cluster or a CI gives its workloads. The [OIDC
guide](https://github.com/pando85/passless/blob/master/docs/raa/oidc.md#workloads) has the pod's side, and what the cluster
must allow. Not together with Vault:

```yaml
workloadIdentity:
  - name: cluster
    issuer: https://kubernetes.default.svc.cluster.local
    audience: https://raa.example.com/mcp      # what the pod asks its token for
    rules:
      - name: agents
        claims:
          /kubernetes.io/namespace: agents
        shared: true
caBundle:
  configMap: kube-root-ca.crt                  # the CA of the cluster's API
```

## Passkeys that users send from their computers

With `sync`, the passless of each user in `oidc.users` can send copies of their passkeys. It needs a second client at the
identity provider, a role for it in Vault, and a public route to `/sync/v1` alone. What each part is for, and the settings
of Vault and of the providers: [the operator's guide](https://github.com/pando85/passless/blob/master/docs/raa/sync-server.md).

```yaml
sync:
  enabled: true
  issuer: https://idp.example/oauth2/openid/passless-sync
  audiences: [passless-sync]
vault:
  sync:
    role: passless-sync
    authMount: jwt-sync        # only if it has a login of its own in Vault
ingress:
  enabled: true
  className: nginx
  hosts:
    - host: raa.example.com
      paths: [{path: /sync/v1, pathType: Prefix}]
networkPolicy:
  enabled: true
  from:                        # the MCP gateway, and the ingress controller
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: agentgateway-system}}
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress-nginx}}
```

## Names inside the cluster

For a Vault in the same cluster, set `vault.address` to its full name, such as `https://vault.vault.svc.cluster.local:8200`,
if its certificate has that name; the same goes for `firecrawl.url`. The pod then finds it without trying the search domains
first. Leave issuers as the provider names them: they must be the same as in the tokens.

The pod's `dnsConfig` repeats a lost DNS question after 1 second instead of 5, and sets `ndots` to 4. Do not lower it: with
3, `vault-0.vault-internal.vault.svc` is asked outside the cluster first, with 2 also `vault.vault.svc`, and with 1 even
`vault.vault`, which may then lead to someone else's server. If you change one option, repeat the others: the list is
replaced as a whole. To get the cluster's defaults back:

```yaml
dnsConfig:
  options: []
```

## Reading signed-in pages with Firecrawl

`firecrawl.url` and `firecrawl.sites` add a tool that returns pages behind a login as Markdown, read by a
Firecrawl you already run. It gets the session's cookies, and by default shares them with every host of the
site's parent domain and logs them: apply
[this fix](https://github.com/pando85/passless/blob/master/docs/raa/firecrawl.md#a-firecrawl-you-already-run)
first.

```yaml
firecrawl:
  enabled: true
  url: http://firecrawl-api.firecrawl.svc.cluster.local:3002
  sites: [example.com]
networkPolicy:
  enabled: true
  extraEgress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: firecrawl
          podSelector:
            matchLabels:
              app: firecrawl-api
      ports:
        - port: 3002     # the pod's port
          protocol: TCP
```

## Space and memory for the browsers

Each session is a browser. What websites store in it, and its cache, are in a volume in memory that all browsers of the pod share:

| Value | Default | |
| --- | --- | --- |
| `gateway.maxSessions` | 8 | Browsers at the same time |
| `passless.browserProfileMib` | 128 | MiB that each may take there. One that takes more is ended, and its agent is told why |
| `runSize` | empty | Size of the volume. Empty: the limit above for each session, and for at least eight |
| `tmpSize` | empty | Size of `/tmp`, in memory too, with the temporary files of the MCP servers. Empty: 64 MiB for each session, and for at least eight |
| `resources.limits.memory` | none | For the whole pod, with these volumes in it. We suggest 8Gi for eight sessions |

If your agents use a site that keeps a lot offline, such as a map or a mail program, raise `browserProfileMib`. The volume then grows
with it, unless `runSize` is set. [What the limit does, and what not](https://github.com/pando85/passless/blob/master/docs/raa/security.md#the-space-of-a-browser),
with a diagram.

## Exposing it

The gateway speaks plain HTTP, unless it has a [certificate](#tls-inside-the-cluster). Keep it inside the cluster behind an MCP gateway, or expose it over TLS with
`ingress` or `httpRoute`. Its sessions are long-lived: set the proxy's read timeout [above the longest call](https://github.com/pando85/passless/blob/master/docs/raa/clients.md#behind-agentgateway), such as 5 minutes.

With static tokens, also set `gateway.trustedProxies` to the proxy's addresses. Otherwise the gateway sees all
clients as one, and one client's wrong tokens make all of them wait.

## TLS inside the cluster

Between the ingress or MCP gateway and the pod, tokens travel in plain HTTP. If neither a service mesh nor your network plugin
encrypts that, let the gateway do it ([when it helps](https://github.com/pando85/passless/blob/master/docs/raa/architecture.md#tls-inside-the-cluster)).
For example with cert-manager and a CA of your own:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: raa-internal-tls, namespace: raa}
spec:
  secretName: raa-internal-tls    # not the one of the ingress, which is for its public name
  dnsNames: [passless-raa.raa.svc, passless-raa.raa.svc.cluster.local]
  issuerRef: {name: internal-ca, kind: ClusterIssuer}
```

```yaml
gateway:
  tls: {existingSecret: raa-internal-tls}    # with tls.crt and tls.key
```

- The Service's port then speaks **only HTTPS**, and its name is `https` instead of `http`. Clients in the cluster use
  `https://passless-raa.raa.svc:8080/mcp` and must trust the CA (Node: `NODE_EXTRA_CA_CERTS`).
- **What is in front must speak HTTPS to it**, and check the certificate: with `httpRoute` a
  [BackendTLSPolicy](https://gateway-api.sigs.k8s.io/reference/api-types/policy/backendtlspolicy/) for the Service, in agentgateway
  [`backendTLS`](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/backend-tls/), with
  `ingress` the annotations of its controller. The one that turns on HTTPS often checks nothing: ingress-nginx needs
  `proxy-ssl-secret`, `proxy-ssl-verify: "on"` and `proxy-ssl-name` besides `backend-protocol: HTTPS`.
- **A renewal needs no restart** and ends no session. Kubernetes takes about a minute to bring the new files into the pod, and the
  gateway looks at them every 10 seconds.
- The Secret must exist before the pod starts. Metrics stay plain HTTP.
- With `existingConfigMap` too, turn it on with this value and not in `gateway.toml`: the probes and the Service follow it.

## Several pods, and updates that cut no session

By default there is one pod, and an update ends its sessions. With `peers`, pods work together: a new one starts first, and
the old one lets its sessions finish, for up to 10 minutes. It needs `oidc` with passkeys in Vault, a certificate for
the DNS name `<name>-peers.<namespace>.svc`, and a random key:

```yaml
replicaCount: 2                           # 1 is enough if only updates matter
peers:
  enabled: true
  tls: {existingSecret: raa-peers}        # tls.crt, tls.key, ca.crt
  handleKey: {existingSecret: raa-handles}  # handle-key, from `openssl rand -base64 32`
persistence: {enabled: false}
audit: {stdout: true}
networkPolicy: {enabled: true}
```

**If the release runs already,** upgrade with `replicaCount: 1` first, and raise it in a second upgrade: otherwise agents
get 404 again and again until all pods are ready.

[High availability](https://github.com/pando85/passless/blob/master/docs/raa/high-availability.md) has the certificate,
the sizes (**an update needs room for twice the pods**), what users notice, and troubleshooting.

## Security

- **Chromium's sandbox** needs a user namespace, which the `RuntimeDefault` seccomp profile forbids. The
  default is `Unconfined`. To run under a profile, and in a namespace with the `restricted` Pod Security
  Standard, set `seccomp.type: Localhost` and put the
  [profile](https://github.com/pando85/passless/blob/master/contrib/raa/seccomp.json) on your nodes.
  `seccomp.installer.enabled` does that with a DaemonSet, which itself needs a namespace that allows
  `hostPath` and root. Nodes that restrict user namespaces with AppArmor (Ubuntu 23.10 and later) need
  `kernel.apparmor_restrict_unprivileged_userns=0`.
- **`networkPolicy.enabled: true` is recommended.** Agents open the pages they are told to, from inside your
  cluster: the policy keeps them out of private networks and the cloud's metadata service. Allow an identity
  provider or Vault inside the cluster with `networkPolicy.extraEgress`. Without it the gateway still refuses
  to open private sites, but not a redirect to one or what a page requests by itself. To let agents open one,
  list it in `gateway.allowPrivate`, and in `extraEgress` if the policy is on.
- Users are separated by profile, not by process. Share a release only between users who trust each other
  ([details](https://github.com/pando85/passless/blob/master/docs/raa/security.md)).

- **Rules** limit where a page can lead an agent to sign in. List the sites, or deny the sensitive ones, if
  the store also has passkeys that are not for agents, as your own password store does.

- **The audit** is in files on the volume. The gateway's takes up to 200 MiB (`audit.gatewayMaxBytes`), more for a
  while if it was larger before an upgrade; the daemon's up to 512 MiB (`audit.daemonMaxMib`). Then the oldest
  records are deleted, and a new one says which and whose. Each user may write 8 MiB of the latter a day (`audit.userMibPerDay`), about 4000 sign-ins. Whoever
  has used them up begins nothing new until some is free again, and `passless agent-admin quota` in the pod shows it.
  Their requests may write as much into the gateway's file; over it they are served, but only
  [counted](../../docs/raa/security.md#the-audit-trail).
  A full volume stops every sign-in: watch its free space.
  `audit.stdout: true` also writes both to the pod's standard output for your log collector, which you want to
  keep every line, and without `persistence`. It names users and the sites they sign in to, so it is off by default
  ([details](https://github.com/pando85/passless/blob/master/docs/raa/security.md#the-audit-on-standard-output)).

- **Metrics** for Prometheus: `metrics.enabled`, and `metrics.serviceMonitor` for its operator. They name nobody
  and need no token; with the network policy, `metricsFrom` says who reads them (nobody, if only `from` is set)
  ([details](https://github.com/pando85/passless/blob/master/docs/raa/metrics.md)).
- **Alerts and a Grafana dashboard:** `metrics.prometheusRule` and `metrics.dashboard`
  ([what they show](https://github.com/pando85/passless/blob/master/docs/raa/metrics.md#alerts-and-a-dashboard)).

The pod is ready once its daemon answers and it has fetched the identity provider's keys. If it stays unready
(`helm install --wait` times out), its log says what is missing: with `oidc` and no static token, usually a
provider it cannot reach. A later outage of the provider, or of Vault, does not make it unready.

## Verifying

The chart is signed with GPG ([key](https://github.com/pando85.gpg)) and, like the image, with Sigstore:

```bash
curl -fsSL https://github.com/pando85.gpg | gpg --dearmor > pando85.gpg
helm pull oci://ghcr.io/pando85/helm-charts/passless-raa --version <version> --verify --keyring pando85.gpg

cosign verify ghcr.io/pando85/helm-charts/passless-raa:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/pando85/passless/\.github/workflows/rust\.yml@refs/tags/v'
```

## Upgrading

The chart and the image have the same version. If you set `image.tag`, change it with the chart: an image up to
0.32 has no `/readyz`, so with this chart its pod never becomes ready, and with `peers` one that is older than the
chart may end all sessions at each update instead of draining. An image older than 0.37.0 also needs
`passless.browserCdpExpose: port`, or its MCP servers cannot reach the browser. Read the
[release notes](https://github.com/pando85/passless/releases) first.

```bash
helm upgrade passless-raa oci://ghcr.io/pando85/helm-charts/passless-raa -n passless-raa --values values.yaml
```

**To 0.38.0:** each user gets limits, 60 new sessions an hour after 20 in a row, and 8 MiB a day in the daemon's audit. A script
that opens a session for each call can reach the first: raise it with `gateway.maxSessionStartsPerHour`. `[agents.limits]` or
`[agents.quota]` in `passless.extraConfig` replaces the chart's own table. With `peers`, a pod of 0.37.1 that restarts during the
upgrade may not start again, since it doesn't know the new settings. Its sessions end, and the upgrade goes on and replaces it.

**To 0.37.0:** the daemon's audit log gets a limit of 512 MiB. If yours is larger, its oldest records are deleted at the
first start: copy them first if you want to keep them, or set `audit.daemonMaxMib: 0`. 0.36.0 and older do not start with
a log whose oldest records were deleted: before `helm rollback`,
[move it away](https://github.com/pando85/passless/blob/master/docs/agents/audit.md#deleting-old-records). With `peers`,
a pod of 0.36.0 that restarts during the upgrade may not start again, since it doesn't know this setting. Its sessions
end, and the upgrade goes on and replaces it.

To rotate the encryption key, add the new one to the Secret, point `encryption.key` to it and
`encryption.previousKey` to the old one, and upgrade. With `peers` this takes
[two steps](https://github.com/pando85/passless/blob/master/docs/raa/high-availability.md#changes-in-two-steps).
Keep the old key until every passkey has been encrypted again:
[how to see that](https://github.com/pando85/passless/blob/master/docs/raa/vault.md#changing-the-encryption-key).
A passkey that is still under a removed key cannot be opened, until you set that key again. The other passkeys work.

## Uninstallation

```bash
helm uninstall passless-raa -n passless-raa
```

The volume claim stays, since it can hold passkeys (`persistence.keep`). Delete it yourself:
`kubectl -n passless-raa delete pvc passless-raa`.

## Values

[values.yaml](https://github.com/pando85/passless/blob/master/charts/passless-raa/values.yaml) documents every
value; `helm show values oci://ghcr.io/pando85/helm-charts/passless-raa` prints them.
