# Remote agent access (RAA)

> **EXPERIMENTAL.** Like [agent mode](../agents/README.md), RAA is not yet validated for production
> use.

RAA lets an MCP client somewhere else (Claude Code on your laptop, an agent in CI) drive a headless
browser that can sign in with passkeys. One container, `ghcr.io/pando85/passless-raa`, runs the
agents-only Passless daemon, the managed Chromium, the MCP browser servers and `raa-gateway`, which
authenticates clients with bearer tokens. Caddy terminates TLS in front of it.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/remote-agents-dark.svg">
    <img src="../../assets/remote-agents-light.svg" alt="AI agents connect over MCP, through an MCP gateway or an HTTPS proxy, to one container. Its gateway checks who is calling and gives each session a new browser. When a site asks for a passkey, the rules allow or deny it. Optional: an identity provider, passkeys in Vault, and copies of the passkeys from your computer." width="860">
  </picture>
</p>

How the parts work together, with diagrams: [architecture](architecture.md). It also shows the
[deployment shapes](architecture.md#deployment-shapes), for one user or for several, [how an agent names its
browser](architecture.md#how-an-agent-names-its-browser), and [TLS inside the cluster](architecture.md#tls-inside-the-cluster).

1. [Deploy](deploy.md): compose, DNS and TLS, the `pass` backend's secrets, upgrades, backups.
2. [Clients](clients.md): Claude Code and other MCP clients, Playwright or chrome-devtools per token.
3. [Security](security.md): the trust boundary, what a token grants, revocation, the audit trail,
   known limitations.
4. [Users from an identity provider](oidc.md) (optional): OIDC access tokens, behind an MCP gateway.
5. [Passkeys in Vault](vault.md) (optional): each OIDC user's passkeys in their own Vault folder.
6. [Sending your passkeys to RAA](sync.md) (optional): passless on your computer keeps the server's copies up to date.
   For operators: [setting it up at the server](sync-server.md).
7. [Reading signed-in pages with Firecrawl](firecrawl.md) (optional): page text behind a login, without
   showing the agent the session.
8. [Metrics](metrics.md) (optional): sessions, refusals and durations for Prometheus, with
   [alerts and a dashboard](metrics.md#alerts-and-a-dashboard).
9. [Kubernetes](../../charts/passless-raa/README.md): the Helm chart, instead of compose.
   [Changed rules and blocked users](../../charts/passless-raa/README.md#changing-the-rules) replace no pod.
10. [High availability](high-availability.md) (optional): several pods in Kubernetes, and updates that cut no session.

Reference: [the image](../../contrib/raa/README.md) (build, `docker run` flags, variables, smoke
tests), [raa-gateway](../../tools/raa-gateway/README.md) (configuration, allowlists, HTTP
behaviour), [agent rules](../agents/rules.md) and [ADR 0015](../decisions/0015-remote-agent-authentication.md).

What is done and what comes next: [status and roadmap](../plans/raa-status.md).
