# RAA architecture

Remote agent access (RAA) lets an agent on another machine use a browser that can sign in to websites
with a user's passkeys. The agent gets browser tools over [MCP](https://modelcontextprotocol.io/). It never
gets a passkey, and signs in only where the [rules](../agents/rules.md) of its user's profile allow it.

This page explains the parts, how they work together, and where the data is. It needs no knowledge of the code.
To set RAA up, start with the [overview of the guides](README.md). RAA is **experimental**.

**How to read the pictures:** the box with the black header is RAA itself. In a picture of parts, everything dashed is
optional. In a picture of steps, time goes from top to bottom, a dashed arrow is an answer, and a dashed frame has steps that
happen only in the case it names.

- [The parts](#the-parts)
- [A login, and the way of the token](#a-login-and-the-way-of-the-token)
- [Logins without an MCP gateway](#logins-without-an-mcp-gateway)
- [Unlocking the passkeys in Vault](#unlocking-the-passkeys-in-vault)
- [Passkeys that users send](#passkeys-that-users-send)
- [A sign-in with a passkey](#a-sign-in-with-a-passkey)
- [Reading a signed-in page with Firecrawl](#reading-a-signed-in-page-with-firecrawl)
- [The end of a session](#the-end-of-a-session)
- [How an agent names its browser](#how-an-agent-names-its-browser)
- [Several gateways](#several-gateways)
- [TLS inside the cluster](#tls-inside-the-cluster)
- [Where the data is](#where-the-data-is)
- [Deployment shapes](#deployment-shapes), with the [order to set up several users](#set-up-several-users-in-this-order)
- [What an agent can and cannot get at](#what-an-agent-can-and-cannot-get-at)

## The parts

The diagram shows everything that can take part. Look at the box with the black header: the gateway, the daemon and the
browsers are processes of one container, and that container is the trust boundary. Dashed parts are optional.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/parts-dark.svg">
    <img src="images/parts-light.svg" alt="The parts and their connections. An agent sends HTTPS requests with a token to an MCP gateway or TLS proxy, which passes them over HTTP to raa-gateway, port 8080, in the RAA container, the trust boundary. In the container, raa-gateway talks to the MCP browser server over stdio and to the passless daemon over a Unix socket. The browser server drives Chromium over DevTools, and Chromium and the daemon exchange passkey requests. Chromium opens the website. Optional: an identity provider for the login, whose public keys raa-gateway fetches; the user's own passless, which sends sealed passkeys; Vault for the daemon; and Firecrawl, which gets cookies from the browser server." width="860">
  </picture>
</p>

| Part | What it does | What it can do if it is taken over |
| --- | --- | --- |
| **Agent**, an MCP client | Calls browser tools: open, click, type, read | What its user's rules allow: sign in there, and do anything at the sites it is signed in to. So can whoever steals its token |
| **The user's own passless** (optional) | Sends copies of the user's passkeys to the daemon: [sync](sync.md) | It has the user's passkeys anyway. At the server, only this user's store: add passkeys, and delete those that it sent |
| **Identity provider** (optional) | Logs users in and signs access tokens | Be any user, and use the passkeys of all of them where the rules allow it |
| **MCP gateway** (optional), such as agentgateway | Handles the OAuth login of MCP clients, and forwards the user's token | Act as every user whose token passes through, until that token expires. Read and change all that their agents type and see. It cannot make up a user, as raa-gateway checks the token again |
| **TLS proxy**, such as Caddy or an ingress | Terminates HTTPS, if there is no MCP gateway | The same. Static tokens do not expire. With these it also says which address a client has |
| **raa-gateway** | Checks every token, keeps the sessions, lets only listed tools through, writes an audit | Everything in the container, see below. By its role alone: all users' tokens, and all that agents type and read |
| **MCP browser server** | Playwright MCP or chrome-devtools-mcp, started by `passless agent mcp`; turns tool calls into browser commands | Everything in the container. It has no sandbox |
| **passless daemon** | Holds the rules, opens the passkeys, signs, writes an audit | Everything in the container. It holds the encryption key |
| **Chromium** | Opens the pages, headless, with a new profile for each session | A page stays in the browser's sandbox. Code that gets out of it: everything in the container |
| **Vault** (optional) | Stores each user's passkeys, encrypted by the daemon | Delete passkeys or hold them back, and see who has one for which site. It cannot use them |
| **Firecrawl** (optional) | Turns a signed-in page into Markdown | Be the user at the sites whose cookies it gets, as long as these are valid. Give the agent a false page |
| **Website** | Sees an ordinary passkey sign-in | Show the agent text that [leads it astray](#what-an-agent-can-and-cannot-get-at). It cannot get a signature for another site by itself |
| **The host or the cluster** | Runs the container | Everything in the container, and its secrets |

**"Everything in the container"** is, with the `local` and `pass` backends, all passkeys of all users. With Vault it is the
passkeys of the users who are active, and in time of all who come. In both cases also the browsers, with the sites that
they are signed in to, and the tokens of current requests.

The processes in the container run as the same user. So there is no wall between them, or between the users of one
container. [What that exposes](security.md#what-the-shared-user-exposes) is the most important limit of RAA today.

### Ports

| Port | Who listens | Who connects | Protection |
| --- | --- | --- | --- |
| 443, and 80 for the redirect | TLS proxy or MCP gateway | Agents | HTTPS |
| 8080: `/mcp`, `/healthz`, `/readyz`, and with `resource` the [OAuth metadata](#logins-without-an-mcp-gateway) | raa-gateway | The proxy or MCP gateway, agents in the same cluster, health checks | Plain HTTP. `/mcp` needs a token, the others do not |
| 8080: `/sync/v1` (off by default) | raa-gateway | Users' own passless, through a proxy that lets only this path in | Plain HTTP behind the proxy. Needs a token of its own, and the passkeys are sealed: [sync](sync.md) |
| 9090: `/metrics` (off by default) | raa-gateway | Prometheus | Plain HTTP without a token: [never publish it](metrics.md) |
| 8443: `/peer/v1/mcp` (off by default) | raa-gateway | [Other gateways](#several-gateways) | TLS 1.3 with certificates on both sides |
| Random, on 127.0.0.1 | The daemon's [relay](../agents/browser-tools.md#pipe-mode) to the browser; with `browser_cdp_expose = "port"` Chromium's DevTools instead | The MCP browser server | Only inside the container, [closed to web pages](security.md#the-browsers-own-endpoints) |

Port 8080 speaks HTTPS instead, if you give it [a certificate](#tls-inside-the-cluster).

The daemon has no network port. The container has no security key device, so it cannot sign for a browser outside it.

## A login, and the way of the token

With an identity provider, users log in as they do elsewhere, and there are no tokens to hand out. The diagram shows the
first contact of an agent. Look at who checks the token: the MCP gateway, then raa-gateway again, which does not
rely on the first check.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/login-dark.svg">
    <img src="images/login-light.svg" alt="The agent asks the MCP gateway without a token and is told where to log in. After the OAuth login at the identity provider it sends its token. The MCP gateway checks it and passes it on, and raa-gateway checks it again: signature, issuer, audience, lifetime and scope. raa-gateway finds the profile, has the daemon unlock the user's store if the passkeys are in Vault, and has it start a session. The agent gets the session ID." width="860">
  </picture>
</p>

- **The token goes with every request**, and raa-gateway checks it every time. The session ID is only a name: with another
  user's token it is answered as unknown (404).
- **The token stops at the daemon.** The MCP browser server and the browser never get it.
- **Its scope matters.** MCP servers behind one gateway often accept the same audience. The scope is what keeps another of
  them from using a token here ([details](oidc.md#security)).
- **The client refreshes the token.** The session belongs to the user, not to one token, so the browser stays.
- **Static tokens** work without a provider: raa-gateway compares the SHA-256 of the token with its
  [token file](deploy.md#tokens), which also names the profile. They cannot open a store in Vault.

The MCP gateway has two duties: pass the user's token on unchanged, and keep the MCP sessions, since each one is a browser.
For agentgateway these are `passthrough` and `stateful` ([example](oidc.md#agentgateway)).

Setting it up, the refusals, and what happens when the provider is down: [OIDC](oidc.md).

### From a token to a profile

raa-gateway decides again for every request which profile a token stands for. **The first match decides**, from the top of the
diagram to the bottom. The first two steps say whether the token is genuine and for this server, the others who it is.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/token-profile-dark.svg">
    <img src="images/token-profile-light.svg" alt="raa-gateway asks questions about an access token, one after the other. If its issuer is not that of an oidc table, or it is not signed with this issuer's key, in its lifetime and for an accepted audience, the answer is 401: get a new token. If its sub is blocked, or a required scope is missing, it is 403: no access. If the sub is in oidc.users, the token gets the profile of this user. Otherwise the first rule whose claims it all has decides, and it gets the shared profile of that rule. If no rule matches, it is 403." width="860">
  </picture>
</p>

- **Nobody gets in by omission.** A token that no user entry and no rule matches is refused, and so is one whose claim is missing
  or neither text nor a list of texts.
- **Not in the diagram:** no rule is asked about a `sub` that is empty, too long, or has a space or a character outside ASCII. It gets
  403 ([`unusable_subject`](oidc.md#refusals)).
- **Put the narrowest rule first.** If administrators are staff too, the rule for administrators comes before the one for staff.
  The log line of each new session names the rule that decided.
- **Issuers cannot be mixed up.** The `iss` of the token selects one table, and only the keys, audiences, users and rules of that
  table count. The same `sub` at two issuers is two users: `oidc:idp:7` and `oidc:cluster:7`, each with their own sessions.
- **A rule is as good as its claims.** Users must not be able to change them
  ([details](oidc.md#one-profile-for-a-group)), and at an issuer that is open to everyone
  [each rule names the owner](oidc.md#public-issuers).

Complete configurations: [Keycloak](oidc.md#example-keycloak), [Kanidm](oidc.md#example-kanidm),
[a Kubernetes service account](oidc.md#kubernetes).

## Logins without an MCP gateway

In both cases below the agent reaches raa-gateway itself, through a TLS proxy or inside the cluster. What
raa-gateway checks stays the same: signature, issuer, audience, lifetime and scope of every token.

**A person's client that signs in by itself.** Look at the two answers of raa-gateway before the login: from them the client
learns which provider to ask, and for which scopes. It knew only the URL.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/client-login-dark.svg">
    <img src="images/client-login-light.svg" alt="The agent asks raa-gateway without a token. The answer, 401, says where the metadata is, and the metadata names the provider and the scopes. The agent logs in at the identity provider, gets an access token and sends it to raa-gateway, which checks it, finds the profile and returns the session ID." width="860">
  </picture>
</p>

This is off until `resource` names the public URL ([how to set it up](oidc.md#clients-that-sign-in-by-themselves)). Behind an
MCP gateway leave it off, since that one tells clients where to log in.

**A workload: a pod or a CI job.** Look at what is missing: there is no user, no login and no stored secret. The platform
that runs the workload vouches for it with a token that lives for minutes or hours.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/workload-login-dark.svg">
    <img src="images/workload-login-light.svg" alt="An agent in a pod or CI job asks its platform for a token for raa-gateway alone, and gets a short-lived one that names the workload. raa-gateway checks it with the public keys of the platform, finds the profile from claims such as the namespace or repository, and returns the session ID. The agent gets a new token before the old one expires." width="860">
  </picture>
</p>

- **The audience takes the place of the scope.** These tokens have no scopes. Set `sole_audience`, so that raa-gateway
  accepts only those that are for it and for nothing else.
- **The rule decides who gets in.** Anyone on GitHub can get a token of that issuer. A rule there must name the repository or
  its owner, or raa-gateway does not start.
- **Workloads that match one rule share a profile**, with its passkeys. The audit still names each of them.

Users and workloads can use the same gateway: each issuer is one `[[oidc]]` table. If one of the providers is down, the others'
users still get in. Setting it up: [workloads](oidc.md#workloads).

## Unlocking the passkeys in Vault

RAA has no Vault account of its own. The diagram shows how the user's token opens the user's folder, and only that.
Look at the two halves: Vault has the encrypted passkeys, the daemon has the key.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/vault-unlock-dark.svg">
    <img src="images/vault-unlock-light.svg" alt="raa-gateway asks the daemon to unlock the profile with the user's token. The daemon logs in to Vault with it, Vault checks it with the public keys of the identity provider, and returns a Vault token for this user's folder. The daemon keeps it in memory only and lists the passkeys. Later, for a sign-in, it reads the encrypted passkey, decrypts it with its own key, stores it with the next counter, and then signs." width="860">
  </picture>
</p>

- **The store stays open** while the user is active: the gateway renews it with the token of a current request. The gateway
  locks it when the user's last session ends. Without requests, the daemon locks it by itself after 10 to 15 minutes.
- **Each sign-in writes to Vault**, because the signature counter goes up. If that fails, nothing is signed. Reads are cached
  for a minute.
- **If Vault does not answer**, or refuses the token, no session starts (502).
- **Stealing one half is not enough.** Vault's operators and backups have only ciphertext. The container without a user's
  token has a key and nothing to open with it. Somebody who controls the running container has both for the users who
  are active.

How a user's passkeys get there: [below](#passkeys-that-users-send). The policy and the role in Vault, timings and rotation:
[Vault](vault.md). With the other backends the passkeys are on the
container's volume, and nothing has to be unlocked.

## Passkeys that users send

With the [sync](sync.md), the passless on a user's own computer sends copies of their passkeys, for their agents to sign in with.
It is off by default. Look at the two locks on a passkey: the computer seals it for the daemon, and the daemon
encrypts it again for the store. raa-gateway checks who sends it, and does not open it.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/sync-dark.svg">
    <img src="images/sync-light.svg" alt="The user's own passless gets an access token for the sync from the identity provider, seals the passkey for the daemon's key, and sends it through a proxy that lets only /sync/v1 in. raa-gateway checks the token and finds the user's own profile. The daemon opens the seal, checks the passkey, encrypts it with the server's key, and writes it to Vault, where it logs in with the same token." width="860">
  </picture>
</p>

- **One way.** The server lists IDs and sites. It never returns a passkey, and there is no MCP tool for any of this.
- **Its own login in Vault.** The user's store is opened for this one request, and stays closed for agents if it was closed.
- **Nobody waits for it.** If a part does not answer, the computer keeps a note of what changed and tries again. The user's own
  sign-ins and the agents go on.
- **With a `local` store** the last three steps are a file on the volume instead.

What is sent and deleted when: [the user's page](sync.md#what-is-sent-and-when). How to turn it on:
[the operator's page](sync-server.md).

## A sign-in with a passkey

The agent has no tool that signs by itself. It uses the site like a person, for example with a click on "Sign in with a passkey", and
the page asks the browser. In the diagram, look at the daemon: it decides, writes the audit, and only then signs.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/sign-in-dark.svg">
    <img src="images/sign-in-light.svg" alt="The agent's click reaches the website through raa-gateway, which checks token, session and tool, and through the browser. The website asks for a passkey, and the browser passes origin, site and challenge to the daemon. If no rule allows it, the daemon writes policy.deny to the audit and refuses. If a rule allows it, the daemon writes policy.allow to the audit, opens the passkey, stores the next counter, signs, and writes operation.terminal. The website gets the signature, and the browser is signed in. The agent gets the page as text." width="860">
  </picture>
</p>

- **The page's request reaches the daemon** through an extension in the managed browser, which can only pass on passkey
  requests. The daemon ties it to the session that the browser was started for.
- **Rules decide per site:** `allow`, `deny` or `request`. A site that no rule matches is denied. `request` would ask a
  person, and there is none in the container, so it is refused too. See [rules](../agents/rules.md).
- **In the Helm chart, a user without any rule may sign in at every site where they have a passkey.** To restrict that, list the
  sites in `rules` (for all users) or in the user's own `rules`: from the first rule on, a site that none matches is
  denied. The container without the chart starts with no rules, and allows nothing.
- **Limits** apply to a session: its lifetime (`max_session_ttl`) and its number of passkey operations
  (`max_operations`), both in the [profile](../agents/configuration.md).
- **No audit, no signature.** If the record cannot be written, for example on a full disk, nothing is signed.
- **When it is refused**, the page learns only that it gets no passkey. The reason is in the audit, and in the answer of
  [`passless_sign_in`](#a-sign-in-with-a-result).
- **Two audits** fit together. The gateway's says which user or token called which tool. The daemon's says which passkey
  signed for which site, with the same user or token as `external_principal`. See
  [the audit trail](security.md#the-audit-trail).

A new passkey is made in the same way, if the rule also allows `register`. The order of the checks in detail is in the
[agent security model](../agents/security.md#the-signing-path).

## Where may I sign in?

An agent can ask before it tries, with `passless_list_sites`. In the diagram, look at who answers: the daemon, from the
rules that also decide about a sign-in. The browser has no part in it.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/list-sites-dark.svg">
    <img src="images/list-sites-light.svg" alt="The agent calls passless_list_sites. raa-gateway checks the token, the session and that the tool is on its list, and passes the call to passless agent mcp. That asks the passless daemon for the sites of its session's profile. The daemon looks at the rules in force and at what a person approved, and answers with sites, not_allowed and other_sites. The agent gets them with a sentence that explains them. The browser has no part in it." width="860">
  </picture>
</p>

- **It says what the rules allow, not where there is a passkey.** Otherwise a profile with a `*` rule would show an agent at
  which sites its user has accounts.
- **It is about the session's own profile.** The call has no argument that could name another one. Everybody who shares the
  profile sees what was approved for it.
- `other_sites` says what `*` means for all sites that are not listed. For a user of the Helm chart without rules it is
  `allowed`: every site works where they have a passkey.
- A `request` rule counts as `not_allowed` in the container, where nobody can be asked.

[The answer in detail](../agents/browser-tools.md#where-the-agent-may-sign-in).

## A sign-in with a result

With `passless_sign_in` the agent learns what became of a sign-in. In the diagram, look at the two ways: the page asks for the
passkey as always, and the tool asks the daemon what came of it. The page has no part in the answer.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/sign-in-result-dark.svg">
    <img src="images/sign-in-result-light.svg" alt="The agent calls passless_sign_in with a site and a URL, through the gateway. passless agent mcp tells the passless daemon to keep the results for this site from now on. If the rules refuse the site, the daemon records policy.deny in the audit and answers policy_denied with the reason, and no page is opened. Otherwise passless agent mcp opens the page in the browser and drops the page's text. The page asks the daemon for a passkey as always, with rules, audit and signature. passless agent mcp asks the daemon for the result until there is one or time is up. The agent gets the state, the reason and a fixed text." width="860">
  </picture>
</p>

- **Which requests count:** of this session's browser, for exactly this site, from a page of the site itself, and begun after
  the call. A page or frame of another site cannot make a result, nor hide one.
- **`site` is the passkey's domain.** `www.github.com` asks for the passkey of `github.com`: the answer is then `other_site`, with
  the name to use.
- **`passkey_used` is not "signed in".** The daemon knows that it signed. Whether the site accepted it is on the page, and the
  answer says so.
- **It presses no button.** If the page waits for a click, the answer is `no_passkey_request`. The agent clicks and calls again
  with `open = false`.
- The gateway checks `site` and `url` like those of a navigation, so it opens no private address.

[All answers](../agents/browser-tools.md#signing-in-with-a-result).

## Reading a signed-in page with Firecrawl

A browser is a slow way to read many pages. With [Firecrawl](firecrawl.md) the agent gets one more tool,
`passless_scrape`. In the diagram, look at the cookies: they go from the browser to Firecrawl, and never to the agent.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/firecrawl-dark.svg">
    <img src="images/firecrawl-light.svg" alt="The agent calls passless_scrape with a URL. passless agent mcp checks that it is https, that the site is listed and that a rule allows it, gets the cookies for the URL from the browser, and sends both to Firecrawl. Firecrawl gets the page and returns Markdown. passless agent mcp cuts out cookie values, and the agent gets the Markdown." width="860">
  </picture>
</p>

- Only sites in `sites` work, and only if the profile's rules allow a sign-in there.
- If the page shows a cookie's value, it is cut out of the text. Values shorter than 8 characters are not.
- Firecrawl has a working login while it fetches the page. Treat it as part of the trust boundary, and
  [keep it from logging or sharing cookies](firecrawl.md#a-firecrawl-you-already-run).

## The end of a session

A session is one browser with everything it is signed in to. The diagram shows what ends it, and what is cleaned up. Look at
the last note: the website is not told.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/session-end-dark.svg">
    <img src="images/session-end-light.svg" alt="A session ends when the client sends DELETE, after 15 minutes without use, or for other reasons, such as a revoked token. raa-gateway forgets it and ends the MCP browser server. The daemon ends the agent's session, closes Chromium and deletes its profile. After the last session of a user with Vault, the daemon also locks the store and revokes the Vault token. Both write an audit. The website's own session is not logged out." width="860">
  </picture>
</p>

- **Idle time** is `idle_timeout`, 900 seconds by default.
- **A browser that takes too much space** ends alone, and its session goes on: the agent is told why, and gets a new browser
  ([the space of a browser](security.md#the-space-of-a-browser)).
- **A new session can replace an old one:** a user or token at its limit (`max_sessions_per_token`) loses the session that
  was idle for longest.
- **The next request** for an ended session gets 404, and the client starts a new one, with an empty browser. The agent
  must sign in again. [Which clients do that by themselves](clients.md#when-a-session-ends-under-a-running-client).
  The first browser result in every new session says so, since the client does not tell the agent.
- **Newer clients have no sessions.** Their agents open browsers and name them: [next section](#how-an-agent-names-its-browser).
- **The daemon's limit is another one.** After `max_session_ttl` it closes the browser too, but the MCP session goes on: the
  next browser tool call gets a new, empty browser.
- **A cookie outlives the session** if somebody copied it, because the site does not know that the browser is gone.

## How an agent names its browser

MCP has two kinds of revisions, and clients choose. Up to 2025-11-25, the client opens a session with `initialize`,
and names it in a header of each request: one session, one browser. Since 2026-07-28 there are no sessions, and each request
stands for itself. raa-gateway serves both at `/mcp`. The diagram shows how it tells them apart. Look at the right
side: behind the gateway everything is the same, so rules, limits and audit are too.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/revisions-dark.svg">
    <img src="images/revisions-light.svg" alt="raa-gateway checks origin and token of a request at /mcp and then asks up to three questions. If it is initialize, the client opens a session, as in the older revisions. If neither the header nor _meta says 2026-07-28 or later, Mcp-Session-Id names the session. Otherwise header and body must say the same, or the answer is 400, and the argument browser names the session. All three ways lead to a session with one MCP browser server and one browser." width="860">
  </picture>
</p>

Without sessions, the agent itself opens a browser and names it in every call. The gateway adds what is needed for that:
a tool, `passless_open_browser`, and a required argument, `browser`, for all other tools. Look at the two calls
at the end: the one for a browser that is gone gets an answer that the agent can read, and act on.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/browser-handle-dark.svg">
    <img src="images/browser-handle-light.svg" alt="The MCP client discovers the revisions and lists the tools. The agent calls passless_open_browser and gets the handle of a new browser. It calls browser_navigate with the handle, raa-gateway checks that the browser is this user's and the tool is allowed, and passes the call on without the argument. After 15 minutes without use the browser ends, and a call with the old handle gets a tool error: it has ended, open another one." width="860">
  </picture>
</p>

- **The handle is a name, not a credential.** It is in the agent's conversation, and may be in a page. Every call also
  needs the user's token, and another user's handle is answered like one that never existed.
- **Without a handle nothing is guessed**, even if the user has only one browser: two agents of a user would click in
  each other's pages.
- **Several agents** of one user each open their own browser. If one gives its handle to another, their calls take turns.
- **At the limit** (`max_sessions_per_token`) a new browser takes the place of one that nobody used for 5 minutes, the
  longest idle first. If there is none, the agent is told so. It decides when to open a browser, so it must not end what
  another agent works with. The replacement above, at any idle time, is only between sessions of the older revisions.
- **A browser cannot be closed by the agent.** It ends after `idle_timeout`, as the tool's description says.
- **A call that the user cancels** is dropped if it still waits for its turn. One that has started is completed.
- **A call whose answer is lost** may be sent again by the client: this revision demands it. The gateway sees that the client
  was gone when the call ended, and refuses the repetition, as the diagram below shows.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/repeated-call-dark.svg">
    <img src="images/repeated-call-light.svg" alt="A click goes from the agent through client and proxy to raa-gateway and the MCP browser server. The proxy gives up before the click is done, so raa-gateway remembers the call. When the client sends the same click again, the agent gets a tool error: it was carried out, look at the page. The agent then calls browser_snapshot." width="860">
  </picture>
</p>

  It remembers such a call as a hash, until the agent was told or has gone on: another call that comes more than 10 seconds later
  means that. Calls that only look, such as `browser_snapshot`, are carried out again. If the proxy goes on waiting after the client has left, the gateway cannot see that.

Exact behaviour: [raa-gateway](../../tools/raa-gateway/README.md#clients-without-sessions).

## Several gateways

Every session lives in one container, with its browser. raa-gateway can work with others behind one address, so that a
second one takes new sessions when the first is gone. In the diagram, the proxy sends a request to a gateway that
does not have the session. Look at the hop between the two: the session ID names the owner, and the owner checks the token again.
In calls of clients without sessions, the argument `browser` takes the place of the session ID.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/several-gateways-dark.svg">
    <img src="images/several-gateways-light.svg" alt="The proxy sends a tool call to gateway 1, which checks the token, reads in the session ID that gateway 2 is the owner, and passes the call to it on port 8443, over TLS with both certificates. If the owner answers, the agent gets the result. If the owner cannot be reached, the agent gets 404 and the client starts a new session, or without sessions a tool error and the agent opens a browser. If the owner breaks off during the call, the agent is told that the result is unknown." width="860">
  </picture>
</p>

- **Which gateway gets a new session** depends on the user: each user has a fixed order of gateways, and the first one that
  can be reached and has room takes it. So the sessions of one user are normally together.
- **When a gateway dies**, its sessions and browsers are lost. Nothing moves to another one. The clients start new sessions,
  and the agents sign in again.
- **A call that was under way** is not repeated, since a click may already have been carried out. The agent is told that the
  result is unknown.
- **What all of them need:** the same configuration, a key for the session IDs (`RAA_GATEWAY_HANDLE_KEY`), a certificate from
  a CA of their own, and passkeys in one place. This is meant for OIDC users with Vault.

- **A request of the [sync](sync.md)** is answered by the gateway that gets it, and never sent on: the store is the same for all of
  them. Port 8443 does not serve it.

### When a pod is replaced

An update starts a new pod and stops the old one. A browser cannot move from one to the other. So the old pod *drains*: it
opens no new sessions, but keeps those that it has until the agents are done with them. In the diagram, look at the requests
after the stop: the proxy sends them to the new pod only, and they still reach the old one.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/drain-dark.svg">
    <img src="images/drain-light.svg" alt="The new pod asks the old one whether it can reach it, and waits 15 seconds at most. The old pod gets SIGTERM and starts to drain. A tool call for a session of the old pod goes through the proxy to the new pod, and from there on port 8443 to the old one. The result comes back the same way. One more session of the agent opens at the new pod, with a new browser." width="860">
  </picture>
</p>

The old pod then waits for the end of its sessions. Look at the three ways in which one can end, and at what
happens to a request that comes later.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/drain-end-dark.svg">
    <img src="images/drain-end-light.svg" alt="The old pod ends a session when the agent sends DELETE, when no request came for 5 minutes, or when 10 minutes are over. The audit says drained or gateway_shutdown for the last two, and the result of a call that still runs is unknown. With no session left, the old pod locks the stores and exits. A later request for a session that ended gets 404 from the new pod, and the client starts a new session." width="860">
  </picture>
</p>

- **An agent at work notices nothing** if it is done within `drain_timeout`, 10 minutes by default. Its browser stays signed
  in, and its session ID stays the same.
- **An agent that takes longer, or pauses** for `drain_idle` (5 minutes) between two calls, loses its browser, as with any
  [end of a session](#the-end-of-a-session): it gets a new one, and must sign in again. Longer times avoid that, but every
  update may then take as long.
- **For [clients without sessions](#how-an-agent-names-its-browser)** the same holds: the handle of a browser names the old
  pod. Once the browser has ended, the agent is told to open a new one.
- **During the drain both pods run,** each with browsers of its own. The cluster needs the memory for both.
- **The old pod keeps its configuration.** A user who was removed in the update keeps their session until the old pod is gone
  ([how to cut it at once](oidc.md#removing-a-user)).
- **Kubernetes must wait for it:** `terminationGracePeriodSeconds` has to be 45 seconds more than `drain_timeout`, or it kills
  the pod and all sessions in it.
- **A gateway without peers does not drain.** While it drained, nobody could sign in. It gives open requests 10 seconds and
  then ends all sessions.
- **If the passless daemon dies,** the gateway beside it ends all sessions at once, also during a drain: without the daemon no
  browser works.

Exact order and times: [stopping](../../tools/raa-gateway/README.md#stopping).

The [Helm chart](../../charts/passless-raa/README.md) sets this up with `peers`. How many pods to take, what users notice,
and what to do when something is wrong: [high availability](high-availability.md). Settings and exact behaviour:
[raa-gateway](../../tools/raa-gateway/README.md#several-gateways).

## TLS inside the cluster

Every request has a token in it, and an answer can have a page behind a login. From the agent to the proxy or MCP gateway
that is HTTPS. Look at the last hop, the thick arrows: it is plain HTTP by default, and can cross the network between
two nodes.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/cluster-tls-dark.svg">
    <img src="images/cluster-tls-light.svg" alt="An agent outside the cluster always uses HTTPS up to the ingress or MCP gateway. The last hop, from there or from an agent in a pod to raa-gateway on port 8080, is HTTP, or HTTPS if raa-gateway has a certificate. cert-manager renews that certificate in a Secret, which is mounted into the pod and read again when it changes." width="860">
  </picture>
</p>

Something else may protect the last hop already:

| Your cluster | What to do |
| --- | --- |
| A service mesh with mutual TLS, or a network plugin that encrypts between nodes (WireGuard in Cilium or Calico) | Nothing: it covers this hop too |
| One node, or a network that you trust like the machines on it | Nothing, as with [compose](#one-user-one-container), where the hop never leaves the host |
| None of these | Give raa-gateway a certificate: `tls_cert` and `tls_key`, in the chart `gateway.tls` |

It does not replace the ingress. That one has the public name, gets a certificate for it from a public authority, and
serves other things at the same address. raa-gateway only reads two files. With them, the ingress or MCP gateway makes a
second TLS connection to the pod, and must be told to: [how](../../charts/passless-raa/README.md#tls-inside-the-cluster).

- **What it protects:** tokens and pages, against whoever can read the network. A client that checks the certificate also knows
  that it talks to raa-gateway. It says nothing about the client: that is what the token is for.
- **With the [sync](#passkeys-that-users-send) it matters more.** The passkeys in it are sealed, but whoever records this hop and later
  gets the server's encryption key can open them. A recording of TLS stays closed, even to somebody who gets both keys later.
- **What it does not:** the ingress or MCP gateway still sees everything, as it ends the first connection.
- **A renewed certificate needs no restart,** so no session ends for it. raa-gateway looks at the files every 10 seconds
  ([details](../../tools/raa-gateway/README.md#https)).
- **Between several gateways** there is always TLS, with [other certificates](#several-gateways).

## Where the data is

"The container's user" is any process in the container, including code that breaks out of the browser. Whoever controls the
host or the cluster can read all that the container can.

| Data | Where | Encrypted with | Who can read it |
| --- | --- | --- | --- |
| Passkeys, `local` | The volume, `/data` | AES-256-GCM, with a key derived from `PASSLESS_ENCRYPTION_KEY` for each file | The daemon. Somebody with only the volume sees the sites, in the file names |
| Passkeys, `pass` | A git clone on the volume, and its remote | GPG, for the recipients in `.gpg-id` | The owners of these GPG keys. **The container's own key is on the same volume**, see the next row |
| GPG key and SSH deploy key, `pass` | The same volume, `/data/gnupg` and `/data/ssh` | The GPG key with its passphrase, if you gave it one. The SSH key not | Whoever has the volume or its backup: without a passphrase on the GPG key, they can open the passkeys |
| Passkeys, Vault | One secret for each, `<prefix>/<user>/<site>:<credential ID>` | As with `local`, before they are sent | The daemon while the user's store is open. Vault's operators see users and sites |
| Passkeys on their way from a [user's computer](sync.md#what-is-encrypted-where) | In each request | Sealed for the daemon with HPKE, inside TLS up to the proxy, and [behind it if you turn that on](#tls-inside-the-cluster) | The daemon. Whoever has the encryption key and a recording of the requests |
| Login of the sync | The user's computer, `~/.local/state/passless/sync/` | Not. Mode 0600 | The user's programs |
| Encryption key | The container's environment, from a Secret or `.env` | Not | The daemon, and the container's user |
| Private key of a passkey, opened | The daemon's memory, for one signature | Not. Kept out of swap and core dumps where the system allows it | The daemon |
| Access tokens | In each request, and in memory while they are used | TLS up to the proxy, then plain HTTP to port 8080, unless that [has a certificate](#tls-inside-the-cluster) | The proxy, the MCP gateway, raa-gateway. For users with Vault also the daemon and Vault |
| Key of the gateway's own certificate | A file, if [turned on](#tls-inside-the-cluster). With the chart from a Secret | Not | The gateway, and the container's user, who can pose as the gateway with it until the certificate ends |
| Key of the certificate [between gateways](#several-gateways) | A file, if there are several. With the chart from a Secret | Not | The gateway, and the container's user, who can pose as a gateway to the others with it |
| Key for the session IDs, with several gateways | The container's environment, from a Secret. The gateway wipes it after the start | Not | The gateway, and the container's user |
| Static tokens | `/data/tokens.toml` | Only their SHA-256 is stored | Nobody can read the token itself |
| Vault token | The daemon's memory, 15 minutes at most | Not | The daemon |
| Cookies of websites | The browser's profile below `/run/passless`, in memory, until the session ends | Not | The browser and its MCP server. Firecrawl during a fetch. The agent has no tool to read them |
| Audit of the gateway | `/data/gateway-audit.jsonl`, at most 200 MiB, then the oldest lines go | Not | Whoever has the volume. It names users, tools and results |
| Audit of the daemon | `/data/agent-audit/`, at most 512 MiB, then the oldest records go | Not. Its records are chained, which shows damage and careless changes. Whoever controls the container can forge them: [collect them elsewhere](security.md#the-audit-on-standard-output) | Whoever has the volume. It names users and sites |
| Both audits, collected | Standard output, if [turned on](security.md#the-audit-on-standard-output) | Not | Your log collector |
| Metrics | Port 9090, if turned on | Not | Whoever reaches the port. They name nobody |

The formats: [encrypted store](../ENCRYPTED_LOCAL_STORE.md), [audit](../agents/audit.md), [metrics](metrics.md).

## Deployment shapes

### One user, one container

[Compose](deploy.md) runs this. Look at what is public: only Caddy. The passkeys are on the volume (`local`), or in your
own password store (`pass`), which the container clones from git.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/one-user-dark.svg">
    <img src="images/one-user-light.svg" alt="On your server, Caddy takes HTTPS requests with a static token on ports 80 and 443 and passes them over HTTP to the RAA container, port 8080. The container uses the volume /data and opens websites over HTTPS. Only with pass, it also reaches a git remote over SSH." width="860">
  </picture>
</p>

- **Public:** 80 and 443. Caddy forwards every path of the gateway: `/mcp`, and `/healthz` and `/readyz`, which only say
  whether it works. With `resource`, also the OAuth metadata, which says only where to log in.
- **Internal:** 8080 stays on the compose network. If you turn on metrics, do not publish 9090.
- **`pass`** also gives the container a GPG subkey and a deploy key, which are then on the volume.
  [Its risks](security.md#pass-backend) differ from those of `local`.

### Several users in Kubernetes

The [Helm chart](../../charts/passless-raa/README.md) runs this. Look at the only way in: agents reach the MCP gateway, and
nothing else reaches the pod. The dashed way in is for the sync, if you turn it on.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/several-users-dark.svg">
    <img src="images/several-users-light.svg" alt="Agents of several users log in at the identity provider and reach the MCP gateway in the Kubernetes cluster over HTTPS. It passes /mcp over HTTP to the RAA pod. The pod fetches the public keys of the identity provider, uses Vault with the user's token, and opens websites. Optional: users' computers reach only /sync/v1 through an ingress, and Prometheus reads /metrics on port 9090." width="860">
  </picture>
</p>

- **Public:** only the MCP gateway's own address, with its path for this server. The identity provider must be reachable for
  users, for the pod and for Vault.
- **Internal:** the Service with 8080, the metrics, and Vault. The chart creates no `ingress` or `httpRoute` unless you
  turn one on, and behind an MCP gateway you need neither.
- **Turn on `networkPolicy`.** `from` lets only the MCP gateway in, `metricsFrom` only Prometheus. Going out, the policy keeps
  the browser away from private networks, so allow Vault, and a provider inside the cluster, in `extraEgress`.
- **With the [sync](sync-server.md)**, users' computers come through an ingress that knows only `/sync/v1`, beside the MCP gateway.
  Add it to `networkPolicy.from`.
- **Write rules.** A user without any may sign in at every site where they have a passkey
  ([above](#a-sign-in-with-a-passkey)). That is the chart's default. Restrict it if a store also holds passkeys that are not
  for agents.
- **Several pods** can do this together. An update then cuts no session that is in use, and a lost pod takes only its own
  sessions with it: [high availability](high-availability.md).
- **Users share the pod.** Each has their own profile, passkeys and browsers, but no process boundary between them. Share it
  only between people who trust each other.
- **Without an MCP gateway**, agents can come through an ingress with static tokens or access tokens that they got
  themselves ([exposing it](../../charts/passless-raa/README.md#exposing-it)).

### Set up several users in this order

1. **Identity provider:** a scope for this server alone, a client for the MCP gateway, and the users' subjects
   ([OIDC](oidc.md#set-up)).
2. **Vault:** the JWT login, the policy and the role, with the same audience and scope ([Vault](vault.md#vault)).
3. **Chart:** the Secret with the encryption key, then `oidc`, `vault`, one user, the `rules`, and `networkPolicy`, with
   `extraEgress` for a Vault in a private network ([chart](../../charts/passless-raa/README.md#users-of-an-identity-provider-passkeys-in-vault)).
   Keep a copy of the key outside the cluster.
4. **MCP gateway:** pass the token on, keep the sessions ([example](oidc.md#agentgateway)), and let nothing else reach the pod
   (`networkPolicy.from`).
5. **Test with this one user:** `helm test`, connect a client ([clients](clients.md)), register a passkey at a site whose rule
   has `register: allow`, sign in again in a new session, and find both in the [audit](security.md#the-audit-trail).
6. **Optional:** let users [send their own passkeys](sync-server.md), instead of registering new ones for agents.
7. **Add the others,** and turn on [metrics](metrics.md) and the collection of the audit.
8. **Several pods,** if you need them: [high availability](high-availability.md#from-one-pod-to-several).

## What an agent can and cannot get at

| An agent can | An agent cannot |
| --- | --- |
| Open any public website, click, type, and read pages | Open private addresses, unless `allow_private` lists them. [Redirects need a network policy](security.md#your-network) |
| Sign in where a rule allows it, as the user of the profile | See or export a passkey, or sign for a site that the rules do not allow |
| Do everything that the user can do at a site once signed in | Read cookies, run scripts or see network traffic through the tools |
| Read what a signed-in page shows, and pass it on | Use another user's session, even with its ID |
| Have several browsers, up to a limit | Change rules, configuration or audit through the tools |

The right column holds for the tools that the gateway lets through. Three limits to know before you deploy:

- **After a sign-in, passless is out of the way.** What the agent then does at the site is not checked, only the tool calls are
  recorded. Allow only the sites that the agent needs, and use accounts with few rights.
- **The container is the boundary.** Code that breaks out of a browser or an MCP server runs as the daemon's user
  ([what it can reach](security.md#what-the-shared-user-exposes)).
- **Pages can lead an agent astray.** A page can contain text that tells the agent what to do. The rules limit where it can
  sign in, not what it believes.

All of them: [security](security.md), with the [known limitations](security.md#known-limitations).
