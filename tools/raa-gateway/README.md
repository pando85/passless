# raa-gateway

Authenticated MCP (Streamable HTTP) endpoint for remote agents. Each MCP session runs one
`passless agent mcp playwright --profile P` process, chosen by the caller's bearer token. Tool
calls are filtered by an allowlist and audited. See
[ADR 0015](../../docs/decisions/0015-remote-agent-authentication.md) and the
[RAA proof of concept plan](../../docs/plans/raa-poc.md).

```bash
# Create a token for the `remote` profile (printed once; only its SHA-256 is stored)
raa-gateway token create --tokens tokens.toml --id agent1 --profile remote

# Serve on 127.0.0.1:8080; put a TLS reverse proxy in front of it
raa-gateway serve --tokens tokens.toml --audit-log audit.jsonl

# Revoke: takes effect immediately, live sessions of the token end
raa-gateway token revoke --tokens tokens.toml --id agent1
```

MCP client configuration:

```json
{
  "mcpServers": {
    "passless": {
      "type": "http",
      "url": "https://gateway.example/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

Run `raa-gateway serve --help` for the session limit, idle timeout, `--allow-tool` and
`--with-access-tool`.
