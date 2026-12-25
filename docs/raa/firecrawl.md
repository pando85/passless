# Reading signed-in pages with Firecrawl

With a [Firecrawl](https://github.com/firecrawl/firecrawl) server next to RAA, an agent can read pages
behind a login as clean Markdown. It signs in with a passkey in the managed browser, then calls
`passless_scrape` with a URL. Passless passes that browser's session to Firecrawl; the agent gets the
text and never the session.

```text
agent --passless_scrape(url)--> raa-gateway --> passless agent mcp --cookies of the site--> Firecrawl --> site
      <-------- Markdown -----------------------------------------------------------------
```

Agents need nothing new: same URL, same token, one more tool in the list. As a diagram:
[architecture](architecture.md#reading-a-signed-in-page-with-firecrawl).

## Set up

In your [deployment](deploy.md) directory, add the overlay to `.env`:

```bash
COMPOSE_FILE=compose.yaml:compose.firecrawl.yaml
```

Name the sites in `config.toml`, each next to a rule that lets the agent sign in there:

```toml
[agents.firecrawl]
url = "http://firecrawl:3002"
sites = ["example.com"]

[[agents.profiles.remote.rules]]
rp_id = "example.com"
authenticate = "allow"
```

```bash
docker compose run --rm --no-deps raa passless config check
docker compose up -d
```

The overlay needs about 2 GB of memory more, and more while it renders heavy pages. Later changes of `sites` in a mounted `config.toml` apply
to the next call. For pages on private addresses, set `FIRECRAWL_ALLOW_PRIVATE=true` in `.env`.

### A Firecrawl you already run

Leave the overlay out and set `url` to its REST API (`firecrawl` in the
[Helm chart](../../charts/passless-raa/README.md)). Its MCP server will not do: it drops the cookies.
Set its API key, if it wants one, as `PASSLESS_FIRECRAWL_API_KEY` in `.env`. Then check
three things on that server:

- **Cookies and logs.** Firecrawl's Playwright service gives a page's cookies to every host of the parent
  domain: reading `app.example.com` sends its session to `cdn.example.com` too, if the page loads
  something from there, and also over plain HTTP. It also logs the headers of every request, cookies included.
  Copy the `command` of `firecrawl-playwright` in
  [compose.firecrawl.yaml](../../contrib/raa/compose.firecrawl.yaml), which fixes both. Without it, list only
  sites whose whole parent domain you trust.
- **Egress.** Two containers open pages: the Playwright service, and the API itself, which downloads files
  (`.pdf`, `.docx`) and fetches pages on which the Playwright service fails. Firewall or network policy rules
  must cover both.
- **JavaScript.** Without the Playwright service, pages that render in the browser come back empty.

## What the agent sees

| Result | Meaning |
| --- | --- |
| `URL`, `Title`, `Status`, then text | the page, read with the session |
| "no session at ..." | sign in with the browser tools first |
| "not in the operator's list" | the site is not in `sites` |
| "redirected to another host" | cookies stay on the host you asked for: ask for the final URL, or sign in again if the session expired |
| a sign-in page | expired, or the site keeps its login outside cookies: use `browser_snapshot` |

## Security

- Firecrawl holds a working login while it fetches a page: treat it as part of the trust boundary. List
  only the sites agents need to read this way.
- The gateway audit records each call (`passless_scrape`, outcome); the container's log names the
  profile and the site. In pipe mode the daemon's audit records each time the cookies of a site are read,
  or refused ([`browser_cookies.read`](../agents/audit.md#other-records)).
- Only `https` pages are read. The cookies are those the browser would send to that URL, and with the
  overlay they go to that host only: not to its subdomains or siblings, nor over plain HTTP. Of several with
  one name, only the most specific is sent: the longest path, then the host's own before a parent domain's.
- There is no tool for Firecrawl's crawl and map, on purpose: they send the cookies to other hosts too, such as
  the parent domain and any host that a sitemap names.
- The site needs a certificate from a public authority: Firecrawl never skips the check for these requests,
  and does not know a private one.
- Requests ask for `zeroDataRetention`. Firecrawl's API, queue, cache and database were checked to keep
  no cookie (images pinned in the overlay); its Playwright log is the exception the overlay filters.
- Firecrawl's API has no authentication in the overlay. It shares a network with `raa` only, but the
  agent's browser is on that network too: it can open the API's URL, without any session attached.
- Revoking a token stops further calls. It does not sign the browser's session out at the site.
