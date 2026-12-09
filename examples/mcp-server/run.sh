#!/usr/bin/env bash
# Runs the example end to end and checks each step. Stack must be up.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
wait_for "the gateway" curl -sf $GATEWAY/healthz
wait_for "the MCP server" curl -s -o /dev/null http://localhost:9000/.well-known/oauth-protected-resource/mcp
CALL='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}'

echo "== without a token: 401, pointing at the protected resource metadata"
curl -si $MCP -d "$CALL" | grep -iE '^(HTTP|www-authenticate)' | tee .hdrs
grep -q 'resource_metadata="http://localhost:9000/.well-known/oauth-protected-resource/mcp"' .hdrs && echo "ok: 401 with resource_metadata"
rm -f .hdrs

echo "== the metadata names the gateway"
curl -s http://localhost:9000/.well-known/oauth-protected-resource/mcp | tee .last.json | jq .
expect '.authorization_servers == ["http://localhost:8080"]' "authorization server is the gateway"

echo "== exchange a grant for a token for the MCP server"
mint_grant && get_token $MCP
expect '.status == 200 and .body.scope == "tickets:read"' "token with scope tickets:read"
claims '{iss, sub, aud, scope, wag: (.wag | {registration, policy, workspace})}'

echo "== call the tool"
curl -s $MCP -H "Authorization: Bearer $(cat token.txt)" -d "$CALL" | tee .last.json | jq .result
expect '.result.content[0].text | startswith("Hello, " + env.AGENT)' "whoami names the agent"

echo "== a token issued for another resource is refused"
mint_grant && get_token https://other-api.example.test >/dev/null
code=$(curl -s -o /dev/null -w '%{http_code}' $MCP -H "Authorization: Bearer $(cat token.txt)" -d "$CALL")
echo "HTTP $code"; [ "$code" = 401 ] || { echo "FAIL: expected 401"; exit 1; }
echo "ok: token for https://other-api.example.test refused"
echo PASS
