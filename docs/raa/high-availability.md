# High availability

In Kubernetes, several RAA pods can serve the same users. A pod that is replaced then lets its sessions finish, and one
that is lost takes only its own sessions with it. The [Helm chart](../../charts/passless-raa/README.md) sets this up
with `peers`. This page explains what it does for you, how to turn it on, and what to do when something is wrong.

It needs users of an [identity provider](oidc.md) and [passkeys in Vault](vault.md): only then does no pod have anything
that the others lack, except its live browsers. **A live browser never moves to another pod.**

- [What you get](#what-you-get)
- [The parts](#the-parts)
- [The life of a pod](#the-life-of-a-pod)
- [What users and agents notice](#what-users-and-agents-notice), and [measured times](#measured-times)
- [What Vault must offer](#what-vault-must-offer)
- [How many pods, and how large](#how-many-pods-and-how-large)
- [From one pod to several](#from-one-pod-to-several), and [back](#back-to-one-pod-without-peers)
- [Changes in two steps](#changes-in-two-steps)
- [An update that is stuck](#an-update-that-is-stuck)
- [Removing a user at once](#removing-a-user-at-once)
- [What can cut a drain short](#what-can-cut-a-drain-short)
- [Security](#security)
- [Troubleshooting](#troubleshooting)

## What you get

| | One pod, the default | One pod with `peers` | Two or more pods |
| --- | --- | --- | --- |
| **An update** | Ends all sessions. No sign-ins until the new pod is ready | Cuts no session that is in use: the new pod starts first, and the old one lets its sessions finish | The same, pod after pod |
| **A node is drained** | The same as an update | Sessions in use survive, but requests fail until the new pod is ready elsewhere, about half a minute | Nobody has to wait |
| **The pod crashes** | Its sessions end. It restarts within seconds | The same, but it takes about 15 seconds longer | The sessions of this pod end, and their users go on with another one at once |
| **The node is lost** | No service until Kubernetes gives it up, after about 6 minutes. With a volume often longer | The same, without the volume | The sessions of this pod end. Others go on, though some requests may still be sent to the lost pod for about a minute |
| **Needs** | Nothing | Identity provider, Vault, a certificate, and room for a second pod during an update | The same, and room for twice the pods during an update |

- **One pod with `peers` is enough** if you want updates that disturb nobody, and can live with a few minutes without
  service when a node dies.
- **Take two or more** if agents must be able to sign in while a node is down or being drained, or if one pod has too
  few sessions. Two are enough for availability; more are for [capacity](#how-many-pods-and-how-large).
- **Vault, the identity provider and the ingress must be highly available too.** Without Vault, nobody can sign in with
  any number of pods.

## The parts

In the diagram, look at the thick arrow: an agent's request can reach any pod. If another one has the session, the pod
passes the request on to it over port 8443. The dotted lines are what each pod reads to be able to do that.

```mermaid
%%{init: {"flowchart": {"rankSpacing": 45, "nodeSpacing": 35}}}%%
flowchart TB
    agents["Agents"]
    front["MCP gateway or ingress"]
    idp["Identity provider"]
    sites["Websites"]
    subgraph cluster["Kubernetes cluster"]
        svc["Service :8080<br>all pods that are ready"]
        subgraph n1["Node 1"]
            a["Pod A<br>sessions of Alice<br>and their browsers"]
        end
        subgraph n2["Node 2"]
            b["Pod B<br>sessions of Bob<br>and their browsers"]
        end
        names["Headless Service<br>addresses of the pods"]
        secrets[("Secrets<br>certificate and CA of the pods<br>key for session IDs<br>encryption key")]
        vault[("Vault<br>passkeys of all users")]
    end

    agents -->|"HTTPS, token"| front
    front --> svc
    svc --> a
    svc --> b
    b ==>|":8443, TLS with both certificates,<br>Alice's request and token"| a
    a -.-> names
    b -.-> names
    a -.-> secrets
    b -.-> secrets
    a -->|"login with the user's token"| vault
    b -->|"login with the user's token"| vault
    a -->|"public keys"| idp
    a --> sites
    b --> sites
```

- **The session ID names the pod** that has the session, and is signed with a key that all pods share. So any pod knows
  where to send a request, also one that has just started, and a client cannot make up a destination.
- **Each user has a preferred pod:** all pods compute the same order of pods for a user, and the first one that is ready
  and has room takes a new session. So the sessions of one user are normally together. If that pod is full, the next one
  is asked.
- **The headless Service** (`<name>-peers`) is only a list of addresses for new sessions. Nothing connects through it.
- **The token is checked twice:** by the pod that gets the request, and again by the one that has the session.
- **`/data` belongs to each pod alone** and is lost with it. With passkeys in Vault, only the audit is there: let your
  log collector take it from [standard output](security.md#the-audit-on-standard-output).

How one request travels, step by step: [architecture](architecture.md#several-gateways).

## The life of a pod

Look at *Draining*: there a pod is gone for new sessions, and still there for the old ones.

```mermaid
stateDiagram-v2
    direction LR
    state "Starting" as starting
    state "Ready" as ready
    state "Draining" as draining
    state "Ending" as ending

    [*] --> starting
    starting --> ready: daemon answers,<br>provider's keys fetched,<br>other pods answer
    ready --> draining: SIGTERM: update,<br>node drain, scale down
    draining --> ending: no session left, or<br>drainTimeout is over
    ready --> ending: daemon dies
    draining --> ending: daemon dies
    ending --> [*]: sessions ended,<br>stores locked
```

| State | Gets requests of agents | New sessions | Sessions that it has |
| --- | --- | --- | --- |
| **Starting** | No | No | None |
| **Ready** | Yes | Yes, up to `gateway.maxSessions` | Work |
| **Draining**, up to `peers.drainTimeout` (10 minutes) | Only through the other pods | Go to the other pods | Work, until they end, or have had no request for `peers.drainIdle` (5 minutes) |
| **Ending**, up to 45 seconds | No | No | End all at the same time |

An update replaces the pods one by one, but does not wait for those that drain. Here two pods are updated while one
agent is at work:

```mermaid
gantt
    title An update with two pods (minutes)
    dateFormat mm:ss
    axisFormat %M:%S
    tickInterval 2minute
    section Old pods
    A ready                              :done, a1, 00:00, 01:00
    A drains, an agent works for 6 minutes  :active, a2, 01:00, 07:00
    B ready                              :done, b1, 00:00, 01:30
    B drains, no sessions                :active, b2, 01:30, 01:40
    section New pods
    C starts                             :c1, 00:30, 01:00
    C ready                              :done, c2, 01:00, 12:00
    D starts                             :d1, 01:00, 01:30
    D ready                              :done, d2, 01:30, 12:00
```

- **A new pod first tries to reach the others,** since many network plugins need a moment until its network policy lets it
  through. A request that it should pass on would find nobody until then, and the agent would give up a session that is
  alive. After 15 seconds it is ready anyway, and logs which pods did not answer. It asks only pods that are ready, not
  those that drain already.
- **When no pod is ready yet,** the new ones find nobody to ask and take all of these 15 seconds: at the first installation,
  when all pods start at once, and when a single pod starts again.
- **Kubernetes kills a pod** `drainTimeout` + 45 seconds after the SIGTERM. The chart sets this.
  `terminationGracePeriodSeconds` is only the 45; if you set the gateway's `RAA_GATEWAY_SHUTDOWN_GRACE` in `env`, the
  chart adds the 2 seconds that each second above 5 takes. It does not see one from `envFrom`.

## What users and agents notice

| When | A session in use | A session that pauses | A new session or sign-in |
| --- | --- | --- | --- |
| **A pod starts** | Nothing. No session moves to it | Nothing | Some users' new sessions go to it from now on |
| **A pod is replaced or removed** | Nothing, for up to `drainTimeout`. Then the call under way is answered with "result is unknown", and the next one with 404 | Ends after `drainIdle` without a request. The next call gets 404 | Opens on another pod at once, with the same passkeys |
| **The daemon of a pod dies** | The call under way is answered with "result is unknown", the next one with 404 | The next call gets 404 | Opens on another pod at once |
| **A pod dies** | The same, if the call came in through another pod. If it came in through this one, the connection breaks off. That also happens to calls for other pods' sessions, which then go on | The next call gets 404 | Opens on another pod at once |
| **A node is cut off** | As when a pod dies, but the call under way takes up to 20 seconds to get its answer | The next call gets 404 after 2 seconds | The same. Until Kubernetes notices, after 40 to 60 seconds, some requests go to the lost pod and time out |
| **Vault does not answer** | Goes on. Sign-ins in it fail | Goes on | Fails (502), on all pods |

- **After a 404** clients start a new session, [most of them by
  themselves](clients.md#when-a-session-ends-under-a-running-client). It has a new, empty browser, so the agent must
  sign in to the websites again.
- **"Result is unknown"** is never repeated by RAA, since a click may already have been carried out. The agent should
  look at the site first.
- **A sign-in that was cut off** does no harm: no signature counter is used twice, and the agent can try again.
- **Users do not log in again** at the identity provider for any of this. Their tokens are good for all pods.
- **A new passkey** can take a minute until another pod that has the user's store open already sees it.
- **Passkeys that users [send from their computers](sync.md)** may go to any pod: all have the same key for them, which
  comes from the encryption key. The other pods see it, and also a deletion, within a minute.

### Measured times

From the [gate for releases](../../RELEASE.md#several-pods), in [kind](https://kind.sigs.k8s.io) with Kubernetes' default
settings, two or three pods on nodes of their own, the images already on the nodes, and agents that sign in with real
browsers. Your cluster may need longer to start a pod.

| What happened | What took how long |
| --- | --- |
| **The node with a user's session was cut off** | The call under way was answered after 14 seconds, the next one got 404 after 2 seconds, and 20 to 21 seconds after the cut the user was signed in again in a new session. No sign-in was repeated. Other users' sessions went on through another pod: 388 calls, the slowest took 0.3 to 1.8 seconds, depending on the run |
| **The container with a user's session was killed** | 4 seconds later the user was signed in again in a new session |
| **A node was cut off or switched off:** requests that each open a new connection | About one in ten timed out during the first minute, the last ones after 39 to 63 seconds |
| **A node without sessions was switched off** | New sessions of others opened and signed in within 4 to 7 seconds, also right after it |
| **A lost pod was replaced** | A new one was ready after 6 minutes, as Kubernetes waits 5 minutes after it has noticed |
| **An update of three pods** | 10 to 14 seconds, plus the drain of the old ones. None of 469 calls failed while all pods were replaced twice |
| **An update of two pods, with clients of the older MCP revisions and of 2026-07-28** at the same time | None of 260 calls and 12 sign-ins failed, and none of 282 and 12 through agentgateway |
| **From 0.34.0, 0.35.1 or 0.36.0 with one pod to one with `peers`** | 5 to 18 seconds from the last answer to the next sign-in |
| **Vault was sealed for a minute** | A sign-in failed after 1 second, a new session with 502 at once. In open sessions no other call failed. The pods could be replaced meanwhile, in 6 to 12 seconds. 2 seconds after Vault was back, the same session could sign in again, and after 7 seconds another user had signed in in a new one |
| **The identity provider was gone for a minute** | Sessions and sign-ins went on. A pod that started meanwhile did not become ready, so the update waited; it was complete 7 to 36 seconds after the provider was back |
| **The Secret with the pods' certificate was changed** | The pods used the new files after 6 to 78 seconds. No sign-in failed |
| **A new passkey** | A pod with an open store of the user saw it after 36 to 58 seconds, also one that the [sync](sync.md) had sent |

## What Vault must offer

Nothing new: the [policy and the role](vault.md#vault) are the same for one pod and for several. But they now matter
more:

- **KV version 2.** Two pods may sign in with one passkey at the same time. Vault then refuses the write of the one that
  comes second, which reads the passkey again and repeats it. That needs the versions of KV 2.
- **One Vault for all pods,** with an answer that shows what was written last. In a Vault cluster, any node will do as
  long as it passes requests on to the active one, as the open-source version does. **Vault Enterprise can answer from
  copies that lag behind** (performance standbys and replicas): that is not tested, so use an address of the active node
  in the primary cluster.
- **Every pod must reach it.** With `networkPolicy.enabled`, name it in `networkPolicy.extraEgress`.
- **More logins.** Each pod logs in for itself: once when a user's first session starts there, and about every five
  minutes while the user is active. Think of Vault's rate limits, if you have any.
- **Availability of its own.** While it is sealed or down, nobody can sign in, but no pod is restarted and no browser
  closed. After that, all goes on without your doing anything.

## How many pods, and how large

Every session is a browser and its MCP server, with a few hundred MB of memory. A pod has at most `gateway.maxSessions`
of them (8), and a user `gateway.maxSessionsPerUser` (4) on each pod.

```text
pods            = sessions at the same time / gateway.maxSessions, rounded up, + 1 for a pod that is missing
memory of a pod = gateway.maxSessions x memory of a session (300 MB; 500 with large sites, 800 after many of them) + 1.5 GB
room for them   = 2 x pods x memory of a pod
```

For example, 20 sessions at the same time with 8 on each pod: 3 pods, and one more, are 4. With 5.5 GB for each pod they
need 22 GB, and room for 44 GB during an update.

- **Why twice?** Pods that drain keep their browsers and their memory while the new ones already run. **If you update
  again within `drainTimeout`, there are three generations.** A `ResourceQuota` must allow for it too. A new pod that
  finds no room stays *Pending*, and the update waits, without harm to the sessions.
- **Requests and limits:** `resources.requests.memory` is what the scheduler counts with; the chart's 512 MB are for one
  browser. Set the memory of a pod from above. The limit must be higher, since a pod over it is killed with all its
  sessions: 8 GB for 8 sessions, as [values.yaml](../../charts/passless-raa/values.yaml) suggests, also have room for many
  large sites and for full volumes.
- **Nodes:** the chart spreads the pods over the nodes where it can (`topologySpreadConstraints`). If it cannot, it puts
  two on one node rather than none. A node drain stops one pod at a time (`podDisruptionBudget.maxUnavailable`).
- **Disk:** `/data` is on the node's own disk. The gateway's audit takes up to 200 MB of it and the daemon's up to 512 MB
  (`audit.daemonMaxMib`); then each deletes its oldest records. Both end with the pod: to keep them, collect the lines
  that the pod writes to its log ([how](security.md#the-audit-on-standard-output)).
- **No autoscaling yet.** `replicaCount` can be changed at any time, and a pod that is removed drains. But a
  `HorizontalPodAutoscaler` does not know which pod has sessions, and is not tested.

## From one pod to several

**This change itself ends all sessions** once, as every update did until now: the pod that runs today cannot drain. Do
it at a quiet time. In this example the release is `passless-raa` in the namespace `raa`.

1. **Passkeys in Vault.** If yours are still on the volume, they do not move: register new ones after the change, or
   keep one pod. If you use Vault already, the volume has only the audit. It stays there when the chart stops using it,
   unless you set `persistence.keep: false`; copy the files if you want to delete it.
2. **The certificate of the pods.** It needs the DNS name `<name>-peers.<namespace>.svc`, and a CA that signs nothing
   else: whoever has a certificate of this CA is taken for one of the pods. With
   [cert-manager](https://cert-manager.io):

   ```yaml
   apiVersion: cert-manager.io/v1
   kind: Issuer
   metadata: {name: raa-selfsigned, namespace: raa}
   spec: {selfSigned: {}}
   ---
   apiVersion: cert-manager.io/v1
   kind: Certificate
   metadata: {name: raa-peers-ca, namespace: raa}
   spec:
     isCA: true
     commonName: raa peers CA
     secretName: raa-peers-ca
     duration: 87600h                          # 10 years
     privateKey: {algorithm: ECDSA, size: 256, rotationPolicy: Never}
     issuerRef: {name: raa-selfsigned}
   ---
   apiVersion: cert-manager.io/v1
   kind: Issuer
   metadata: {name: raa-peers-ca, namespace: raa}
   spec: {ca: {secretName: raa-peers-ca}}
   ---
   apiVersion: cert-manager.io/v1
   kind: Certificate
   metadata: {name: raa-peers, namespace: raa}
   spec:
     secretName: raa-peers
     dnsNames: [passless-raa-peers.raa.svc]
     usages: [digital signature, server auth, client auth]
     privateKey: {algorithm: ECDSA, size: 256}
     issuerRef: {name: raa-peers-ca}
   ```

   Or with openssl (3.2 or later), for a year. You then have to renew it yourself; the log reminds you from a week
   before.

   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=raa peers CA" \
     -keyout ca.key -out ca.crt
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=raa peers" \
     -addext "subjectAltName=DNS:passless-raa-peers.raa.svc" -addext basicConstraints=critical,CA:FALSE \
     -CA ca.crt -CAkey ca.key -keyout peers.key -out peers.crt
   kubectl -n raa create secret generic raa-peers \
     --from-file=tls.crt=peers.crt --from-file=tls.key=peers.key --from-file=ca.crt=ca.crt
   ```

   Keep `ca.key` outside the cluster. Whoever has it can make a certificate for a pod of their own. With cert-manager it
   is in the Secret `raa-peers-ca` in this namespace: [who can use it](#security).
3. **The key for the session IDs:**

   ```bash
   kubectl -n raa create secret generic raa-handles --from-literal=handle-key="$(openssl rand -base64 32)"
   ```
4. **The values,** besides those for `oidc` and `vault`:

   ```yaml
   replicaCount: 1                             # more in step 6
   peers:
     enabled: true
     tls: {existingSecret: raa-peers}
     handleKey: {existingSecret: raa-handles}
   persistence: {enabled: false}               # every pod has its own /data
   audit: {stdout: true}                       # collect it: the files go with the pods
   networkPolicy:
     enabled: true                             # only these pods reach each other's port
     # from, extraEgress: as before
   ```
5. **`helm upgrade`,** then [wait until the old pod is gone](#changes-in-two-steps).
6. **`replicaCount: 2`** or more, and `helm upgrade` again. This ends no session. Do not do it together with step 5:
   Kubernetes would first start more pods of the *old* kind, and leave the old one in the Service until all new ones are
   ready. They do not know each other's sessions, so agents get 404 again and again meanwhile: for 55 seconds when we
   tried it with three pods, and for 5 and 16 seconds in two steps.
7. **Test it.** `kubectl -n raa get pods -o wide` shows the pods on different nodes. Start an agent, let it sign in
   somewhere, delete the pod that has its session (`"event":"session_start"` in its output) with `kubectl -n raa delete
   pod --wait=false POD`, and go on working: the agent should notice nothing.

From then on, a change of `replicaCount` alone replaces no pod and ends no session.

### Back to one pod without peers

Consider `replicaCount: 1` with `peers` instead: it ends nothing, and keeps the updates that cut no session.

Without `peers` the new pod waits for the old ones, and these drain, while nobody can start a session. So tell them to
stop at once. All sessions end:

```bash
helm upgrade passless-raa oci://ghcr.io/pando85/helm-charts/passless-raa -n raa --values values.yaml
sleep 5   # until Kubernetes has begun to stop them
kubectl -n raa get pods -l app.kubernetes.io/instance=passless-raa,app.kubernetes.io/component=gateway \
  -o jsonpath='{range .items[?(@.metadata.deletionTimestamp)]}pod/{.metadata.name}{"\n"}{end}' |
  xargs -r -I{} kubectl -n raa exec {} -c raa -- sh -c 'kill -INT 1'
```

If pods are still *Terminating* after a minute, run the last command again: Kubernetes had not begun yet. With
`persistence.enabled: true` the chart uses its earlier volume again, if it is still there.

## Changes in two steps

While an update is under way, old and new pods work together. So a secret that they share must change in two steps, and
**the second step must wait until no pod from before the first one is left**. `helm upgrade --wait` and `kubectl rollout
status` do not tell: they do not count pods that still drain. This command returns when these are gone:

```bash
kubectl -n raa rollout status deploy/passless-raa --timeout=10m &&
kubectl -n raa get pods -l app.kubernetes.io/instance=passless-raa,app.kubernetes.io/component=gateway \
  -o jsonpath='{range .items[?(@.metadata.deletionTimestamp)]}pod/{.metadata.name}{"\n"}{end}' |
  xargs -r kubectl -n raa wait --for=delete --timeout=15m
```

The 15 minutes must be more than `drainTimeout` + 45 seconds. A pod on a lost node stays in the list until the node is
back or is deleted from the cluster; make sure that the machine is really off before you delete it.

| Change | First step | Wait | Second step | When the old one may go |
| --- | --- | --- | --- | --- |
| **Encryption key** of the passkeys | Finish an earlier change, as there is only one `previousKey`. Add the new key to the Secret, name it in `encryption.previousKey`, upgrade | Yes | Swap the names in `encryption.key` and `encryption.previousKey`, upgrade | When every single passkey was encrypted again: [how to see that](vault.md#changing-the-encryption-key). Not before, or agents cannot sign in with the others |
| **Key for the session IDs** | Add the new key to the Secret, name it in `peers.handleKey.previousKey`, upgrade | Yes | Swap `key` and `previousKey` in `peers.handleKey`, upgrade | After the next wait: empty `previousKey`, upgrade |
| **CA of the pods** | Add the new CA to `ca.crt`, so that it has both | 2 minutes | Replace `tls.crt` and `tls.key` with those of the new CA | After 2 more minutes: take the old CA out of `ca.crt` |

- **What goes wrong in one step:** a pod cannot read a passkey that another one has already encrypted with a key it does
  not know, and answers 404 for sessions whose ID it cannot check.
- **With a new encryption key, users who [send their passkeys](sync-server.md) must log in again,** as with one pod. Tell
  them, with the new fingerprint, when no pod from before the second upgrade is left (the command above): until then one
  that drains can still answer with the old key, and then they must log in once more.
- **The CA needs no upgrade,** since the pods read these files again when they change. The 2 minutes are for Kubernetes,
  which needed up to 78 seconds in our tests to bring a changed Secret into the pods. With cert-manager, `ca.crt` and the
  certificate would change at the same time: put the files of these steps into a Secret of your own and name that in
  `peers.tls.existingSecret` first.
- **A renewed certificate of the same CA** needs none of this.

## An update that is stuck

The old pods go on until a new one is ready. If that takes longer than a few minutes, for example because the new image
cannot be loaded, do not leave it so: **an old pod that restarts now may not start again.** It finds the configuration of
the new version, and refuses settings that it does not know. We saw that from 0.36.0 to 0.37.0. When all old pods have
restarted, nobody can sign in.

If you cannot correct the cause soon, go back to the version before:

```bash
helm history passless-raa -n raa   # which revision worked last
helm rollback passless-raa REVISION -n raa
```

In our test no new pod had become ready, and all three old ones had restarted and failed. 31 seconds after the rollback
they were ready, and the users could sign in with their passkeys again. It can take 5 minutes longer if the pods have
failed for a while, as Kubernetes then waits that long between two attempts.

## Removing a user at once

**To block a user, no pod has to be replaced:** set `blocked: true` for them, in an upgrade that changes nothing else. All pods
apply it [within about two minutes](../../charts/passless-raa/README.md#changing-the-rules). The rest of this section is
for changes that replace the pods, such as deleting a user, and for `passless.reloadRules: false`.

A pod that is being stopped keeps the users and rules that it has. A user whom you remove can go on in open sessions for up to
`drainTimeout`, and until the last old pod starts to drain, they can also open new ones there. To end that at once,
upgrade, and then tell the old pods to stop without draining any longer:

```bash
kubectl -n raa rollout status deploy/passless-raa --timeout=10m &&
kubectl -n raa get pods -l app.kubernetes.io/instance=passless-raa,app.kubernetes.io/component=gateway \
  -o jsonpath='{range .items[?(@.metadata.deletionTimestamp)]}pod/{.metadata.name}{"\n"}{end}' |
  xargs -r -I{} kubectl -n raa exec {} -c raa -- sh -c 'kill -INT 1'
```

The command returns at once, and the pods are gone up to 45 seconds later: the
[wait command](#changes-in-two-steps) tells when. An error that a pod or container is not found means that it has just
ended by itself.

**`kubectl delete pod --now` is not enough here:** Kubernetes goes on waiting for a pod that it is already stopping. We
saw that with Kubernetes 1.37. It ends only a pod that does not drain yet.

This ends the sessions of all users on these pods. In a hurry, first [disable the user in
Vault](vault.md#how-it-behaves): no pod can then use their passkeys, but sites that their browsers are signed in to stay
open. All ways, with their effects: [removing a user](oidc.md#removing-a-user).

## What can cut a drain short

| What | What to do |
| --- | --- |
| `kubectl drain --timeout` or `--grace-period` | Leave them out, or give more than `drainTimeout` + 45 seconds |
| The cluster autoscaler, which by default waits no longer than 10 minutes for a pod on a node that it removes | Raise its `--max-graceful-termination-sec`, or lower `drainTimeout` to 500 |
| The provider's node upgrades and repairs, and nodes that can be taken away at short notice (*spot*) | Look up their limit. Do not run RAA on spot nodes if agents work for long |
| A node that is shut down | The kubelet's `shutdownGracePeriod` counts. Drain the node first |
| A network plugin that closes the connections of pods that are being stopped | None is known to us. Then draining cannot work, and the agents get 404: tell us |

## Security

- **Port 8443** serves only the other pods: it needs a certificate from the CA of the pods, and then a valid token of
  the user as well. A caller with the certificate but without a token gets nothing. It is only believed about the
  client's address.
- **Whoever has the certificate and its key, and answers at the address of a pod, gets requests with users' tokens.** All
  pods have the same one. These can get there:
  - whoever may create pods in the namespace: they can mount the Secrets, and a pod with the labels of the release passes
    its network policy and gets into its Services;
  - whoever may read Secrets there;
  - with cert-manager, whoever may create a `Certificate` or `CertificateRequest` there.

  So give the release a namespace of its own, in which only its operators have rights.
- **Turn on `networkPolicy`.** It lets only the pods of the release reach the port. Without it, everything in the
  cluster can open connections there and keep the port busy, until pods no longer reach each other and sessions seem
  lost.
- **The certificate is in every pod.** Code that breaks out of a browser can read it, and the tokens of users whose
  requests come through that pod. So several pods [do not separate users](security.md#what-the-shared-user-exposes)
  better than one: share a release only between people who trust each other.
- **After a break-in** into a pod, end all pods at once, with other secrets for port 8443:
  1. Put a new CA and certificate into the Secret of the pods, and a new key for the session IDs, under the same names.
     With cert-manager, delete the Secret `raa-peers-ca`, wait until its `Certificate` is ready again, and then do the same
     with `raa-peers`. Changing them by hand or renewing the CA is not enough: cert-manager would go on with the old key.
  2. `kubectl -n raa delete pod --now -l app.kubernetes.io/instance=passless-raa,app.kubernetes.io/component=gateway`.
     That ends all sessions; without `--now` the pods would drain. It does not hurry pods that drain already: for these take
     the [other command](#removing-a-user-at-once).
  3. See if they are gone after a minute. Code in a pod can keep it from stopping when asked: then stop its container on
     the node.

  That secures only port 8443 again. Also think of the rest that was in the pod:
  - Access tokens work until they expire: end the users' sessions at the identity provider, and [disable the users in
    Vault](vault.md#how-it-behaves) until then.
  - Users who had sessions there log out everywhere at the websites, since the cookies may be copied.
  - The encryption key was in the pod too. [Change it](#changes-in-two-steps), but that does not protect what could be read
    until then: a passkey keeps the old key until its next sign-in, and its older versions in Vault keep it after that.
    Whoever may have a copy of a passkey is stopped only by replacing it at the website.

## Troubleshooting

The gateway's log: `kubectl -n raa logs POD`. Of a pod that crashed, add `--previous`.

| What you see | What it means | What to do |
| --- | --- | --- |
| `helm`: "more than one replica needs peers.enabled", or "peers.enabled needs ..." | The chart refuses a combination that would lose sessions or passkeys | [Set up what it names](#from-one-pod-to-several) |
| The pod restarts, "peers with the CA of ... refuse it" | The certificate lacks the name, has expired, is from another CA, or is not for both ends of a connection | The name is in the output of `helm status passless-raa -n raa`. `openssl x509 -noout -text` shows what the certificate has |
| The pod restarts, "RAA_GATEWAY_HANDLE_KEY ... must be" or "is not random" | The key in the Secret is not 32 random bytes | [Create it](#from-one-pod-to-several) with `openssl rand -base64 32` |
| *ContainerCreating*, "secret not found" or "references non-existent secret key" in the events | A Secret, or a key in it, does not exist | `kubectl -n raa describe pod POD` names it |
| "peers: cannot reach 10.0.0.7: ..." while no pod is being replaced | Port 8443 is closed between the pods, or their certificates do not fit | Look at the network policies, also those that the chart did not make. Compare the Secret with what the pods log about their certificates |
| The same, for a short time after a pod died | Its sessions are lost | Nothing |
| "peers: cannot look up ...-peers..." when a pod starts and no other one is ready | There is nobody to find yet | Nothing |
| The same at other times | DNS does not answer. Sessions go on, new ones stay on the pod that gets them | Allow DNS in your own network policies |
| "peers: ... expires soon", later "... has expired (...), and no peer accepts this gateway" | Nobody renewed the certificate. Once it has expired, the pods stay ready but no longer reach each other, and none can start again | Renew it in the Secret: no restart is needed. Let your log collector warn you of the first message |
| "still using the previous certificate" | The new files in the Secret do not fit together | Correct the Secret. Nothing else is needed |
| "peers: could not reach every gateway, clients may lose their sessions: ..." | A new pod tried for 15 seconds, and is ready without the ones named | Once, while a pod was going: nothing. At each update: as for "cannot reach" |
| Agents get 404 at each update | Sessions do not drain, for example with an `image.tag` older than the chart. Or the network policy lets new pods reach the draining ones too late, which they do not check | See if the old pod logs "draining", and whether the new one logs "cannot reach". `readinessProbe.initialDelaySeconds: 30` gives the network more time |
| "the time to drain is over: ending N sessions that are in use" | Agents worked for longer than `drainTimeout` | Raise it, if they should be able to |
| A pod is *Terminating* for minutes | It drains | Nothing, or [end it](#removing-a-user-at-once) |
| "a service exited (status ...); stopping the container", or during a drain "the daemon exited; stopping the gateway at once" | The passless daemon died, perhaps because the pod was out of memory | Look for `OOMKilled` in `kubectl describe pod`, and [raise the limit](#how-many-pods-and-how-large) |
| An old pod is in *CrashLoopBackOff* during an update, "unknown field" | It restarted, and does not know a setting of the new version | [Complete the update or go back](#an-update-that-is-stuck) |
| New pods are *Pending* during an update | There is no room for old and new pods together | [Make room](#how-many-pods-and-how-large), or wait until the old ones are gone |
| 503 for new sessions | All pods are full | `raa_gateway_sessions` and `raa_gateway_sessions_limit` in the [metrics](metrics.md) |
| 503 for one user in the first seconds of an update | A pod that does not know this user yet could not ask all the others | The client may try again |
| `raa_gateway_forwards_total{outcome="lost"}` or `not_sent` grows | Pods break off, or do not reach each other | As for "cannot reach" |

Every setting of the gateway, and its exact answers: [raa-gateway](../../tools/raa-gateway/README.md#several-gateways).
