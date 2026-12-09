# MCP server

An agent gets a **gateway-signed access token** (RFC 9068) for an MCP server and calls a tool with it. The server
is about 100 lines of Go ([`server/main.go`](server/main.go)) using wag-gateway's `protectedresource` package. It:

- answers unauthenticated calls with `401` and `WWW-Authenticate: Bearer resource_metadata=...` (RFC 9728);
- serves protected resource metadata that names the gateway as its authorization server;
- accepts only tokens whose issuer is the gateway, whose audience is its own resource
  (`http://localhost:9000/mcp`) and whose signature matches the gateway's JWKS;
- needs the `tickets:read` scope for its one tool, `whoami`, which names the calling agent and workspace.

It implements just enough of MCP (`initialize`, `tools/list`, `tools/call`) to show the authorization side.

## Run

```sh
../common/setup.sh            # once
./build.sh                    # builds bin/mcp-server (static; the compose file mounts it)
docker compose up -d
./run.sh
docker compose down -v
```

`run.sh` checks:
1. A 401 with `resource_metadata`.
2. Metadata naming the gateway.
3. A token with scope `tickets:read` whose claims record the registration and policy.
4. `whoami` answers with the agent.
5. A token the same agent got for another resource is refused with 401 (wrong audience).

See [docs/guides/mcp.md](../../docs/guides/mcp.md) for MCP clients and servers in production.
