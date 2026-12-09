#!/usr/bin/env bash
# Runs the example end to end and checks each step. Stack must be up.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
wait_for "the gateway" curl -sf $GATEWAY/healthz
wait_for "Keycloak" curl -sf http://localhost:8180/realms/agents

echo "== exchange a grant for a Keycloak token"
mint_grant && get_token https://api.example.test
expect '.status == 200' "got a token"

echo "== Keycloak issued it, to the user linked to this agent"
claims '{iss, preferred_username, azp, exp}' | tee .last.json
expect '.iss == "http://localhost:8180/realms/agents" and .preferred_username == "agent_011demo"' "Keycloak token for agent_011demo"

echo "== an agent with no linked Keycloak user gets nothing"
wag mint -seed demo -iss "$ISSUER" -sub wimse://agents.example.com/issuers/iss_demo/agent/agent_unknown \
  -aud "$GATEWAY" -claim workspace=wrkspc_demo -claim tenant=iss_demo > grant.jwt
get_token https://api.example.test
expect '.status >= 400' "unlinked agent refused"

echo "== a replayed grant gets nothing"
mint_grant && get_token https://api.example.test >/dev/null && get_token https://api.example.test
expect '.status == 400 and .body.error == "invalid_grant"' "replay refused"
echo PASS
