# RAA: status and roadmap

Where the work on [remote agent access](../raa/README.md) stands on 2026-12-26, and what comes next, in order. What each
step does and why is in the [V2 plan](raa-v2.md); this page only says how far it is. Update it with each merge.

## Overview

```mermaid
flowchart LR
    v1["RAA V1<br/>one pod, OIDC,<br/>Vault, sync"]:::done
    s1["1. Foundations<br/>metrics, readyz"]:::done
    s2["2. High availability<br/>several pods"]:::done
    r38["0.38.0<br/>site tools, limits,<br/>changes without a restart"]:::done
    lim["Limits for passkeys<br/>and temporary files<br/>#864"]:::now
    s3["3. Isolation<br/>browser slots<br/>#865"]:::now
    s4["4. Users by group<br/>#866"]:::now
    fin["Last gate and<br/>security review"]:::open
    v1 --> s1 --> s2 --> r38 --> lim --> s3 --> s4 --> fin
    classDef done fill:#1a7f37,color:#fff,stroke:#1a7f37
    classDef now fill:#9a6700,color:#fff,stroke:#9a6700
    classDef open fill:#57606a,color:#fff,stroke:#57606a
```

Green is released, yellow is written in part, grey has not begun.

| Step of the [plan](raa-v2.md#order) | State |
| --- | --- |
| 0. Close V1 | Released |
| 1. Foundations | Released |
| 2. High availability, with MCP 2026-07-28 | Released in 0.36.0 |
| One-way sync (V1-O) | Released in 0.35.0 |
| 3. Isolation: relay and pipe mode (3.1, 3.2) | Released in 0.37.0 |
| 3. Isolation: launcher (part of 3.3) | On master, not used yet |
| 3. Isolation: slots (rest of 3.3) and egress proxy (3.4) | Written, [#865](https://github.com/pando85/passless/pull/865) |
| 3. Isolation: chart, compose, docs (3.5) | [Designed](#slots-in-the-chart-and-compose), not written |
| 4. Claim rules for shared profiles, workload identity | Released |
| 4. Site tools, limits for each user, alerts and a dashboard, changes without a restart | Released in 0.38.0 |
| 4. Users without a restart (V2-G) | G1 released. G2 written, [#866](https://github.com/pando85/passless/pull/866). G3 to G5 [designed](#users-without-a-restart) |

## What comes next

### Limits for passkeys and temporary files

[#864](https://github.com/pando85/passless/pull/864), branch `feat/raa-limits`. Needs no slots, so it goes first. It is written and has
tests. Missing: an independent review, and the tests that its description lists.

### Isolation

1. **Slots and egress proxy**, [#865](https://github.com/pando85/passless/pull/865), branch `feat/raa-slots-egress`. It starts from an older
   master and has to be rebased; its description lists what is missing. #849 was its first part and is closed.
2. **Chart, compose and docs**, as described below.
3. The [gate for V2-B and V2-C](raa-v2.md#how-v2-b-and-v2-c-are-built), a security review, and the release.

#### Slots in the chart and compose

Decided. A trial on kind (Kubernetes 1.37, a namespace that enforces `restricted`) worked with two slots, also after restarts.

- **Off by default** in the first release with slots: `slots.enabled`. One container for each session, `gateway.maxSessions` of them.
- **Each slot** has a user of its own (10011 and up), a read-only root, no capabilities, and `/browser`, `/tmp` and `/dev/shm` in
  memory. A memory limit is required: begin with 1.5 GiB, then measure.
- **The launcher's socket:** an init container makes its directory in an `emptyDir`. All containers mount only that directory (`subPath`), the
  slots read-only.
- **Addresses of the nodes:** a pod adds those of its own node (`status.hostIPs`) to `blocked_networks`. If one is public, the daemon does not
  start until the operator listed the network of the nodes, or said that there are no others. Compose requires `RAA_HOST_ADDRESSES`; `none` is allowed.
- **Seccomp:** with slots the `raa` container uses `RuntimeDefault`. `existingConfigMap` together with slots is refused at first.
- **Nodes** need cgroup v2, and Linux 5.19 for everything. From 5.15 slots work without Landlock, with a warning and a metric.
- **Tests:** the chart's values, `e2e.sh` with slots under `restricted`, part `sharing` of the gate with slots, a smoke test of compose, and the
  memory of eight slots with small and with large sites.

### Users without a restart

After the slots, since it lets people in whom no operator has listed. The design is [V2-G](raa-v2.md#v2-g-users-without-a-restart).

| PR | What | State |
| --- | --- | --- |
| G2 | The set of profiles behind one lock | [#866](https://github.com/pando85/passless/pull/866): written, its review and agent E2E are missing |
| G3 | Templates in the daemon | Not begun |
| G4 | Rules to templates in the gateway | Not begun |
| G4s | Sync for these users | Not begun |
| G5 | Chart, docs and the [gate](raa-v2.md#how-v2-g-is-built) | Not begun |

Decided since that design was written:

- **Templates need slots.** The daemon refuses `[agents.templates]` without `launcher_socket`.
- **Adding and removing a template** needs no restart. Removing one ends the access of its users at once.
- **One issuer for each Vault store:** a new setting `[agents.vault] issuer`, required with templates and optional without. Folders go by
  `sub` alone, so the daemon refuses agents' tokens of any other issuer, compared byte for byte. The chart sets it where there is only one.
- **Listed users of several issuers** with `unlock_store`: the gateway warns at the start.
- **Sync:** `[sync] template` names the template for whoever has a valid sync token. The daemon computes the name of the profile itself, from
  its own `issuer` and the `sub` that Vault verified. It must be the store that the person's agents use.
- **`profile disable`** also stops the sync of that person.
- **A changed `sub`** is a new person with an empty folder. The docs say so; there is no tool for it.
- **No quota for operations per day:** the limits of sessions, starts and audit bound them.

Open: a person who is listed on purpose under two issuers with two profiles. The plan is to refuse that at the start. It would
stop installs that work today, so a warning may be better.

### The end of V2

The whole [release gate](raa-v2.md#release-gate) again, a security review of everything since V1, and the last release. After V2 come the session
broker, passwords and TOTP, and the platform: phases 5 to 7 of the [ADR](../decisions/0015-remote-agent-authentication.md#high-level-roadmap).

## Smaller things to do

- `/readyz` stays ready while the daemon refuses to sign because it cannot write its audit.
- E2E-60, a part of the `gpg` tests ("Corrupted protection") and one relay test (see #865) each failed once, for unknown reasons.
- The number of fetched tags changes what the E2E guard counts.
- `cargo-deny` in CI, and the fuzz crate in `make lint`.
- `serde_cbor` is no longer maintained: replace it.
- crates.io shows no README for the crates.
- Not tested: clusters with IPv6 only or NAT64, OpenShift, other runtimes than Docker and containerd.
- Mermaid diagrams outside of the README and the architecture page could become pictures too (`make diagrams`).

## How a step gets done

1. A branch and a pull request, with tests that fail without the change, and docs with diagrams.
2. An independent review; for what touches a trust boundary also a security review.
3. Merge with rebase when **all** checks are green. The branch rules require only some of them: wait for the browser E2E and the RAA image too.
4. A release: version and changelog in one commit, then the [gate for several pods](../../RELEASE.md#several-pods) with that commit. The tag and
   everything after it are automatic.

`no-ci-auto-fix` and `no-merge-conflict-fix` on a pull request keep forkline-bot from changing it.
