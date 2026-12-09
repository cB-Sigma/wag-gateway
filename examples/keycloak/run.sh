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

echo "== people (ID-JAG): desk-agent acting for alice gets a Keycloak token for alice"
mint_idjag 00u-alice -resource https://api.example.test -scope profile && get_person_token https://api.example.test
expect '.status == 200' "got a token for a person"
claims '{iss, preferred_username, azp, exp}' | tee .last.json
expect '.iss == "http://localhost:8180/realms/agents" and .preferred_username == "alice"' "Keycloak token for the linked user alice"

echo "== the same ID-JAG again gets nothing"
get_person_token https://api.example.test
expect '.status == 400 and .body.error == "invalid_grant"' "ID-JAG replay refused"

echo "== the ID-JAG without client authentication gets nothing"
mint_idjag 00u-alice -resource https://api.example.test && get_token https://api.example.test
expect '.status == 401 and .body.error == "invalid_client"' "unauthenticated client refused"

echo "== bob is linked at the gateway but has no Keycloak link: Keycloak refuses"
mint_idjag 00u-bob -resource https://api.example.test && get_person_token https://api.example.test
expect '.status == 400 and .body.error == "invalid_grant" and (.body.error_description | test("refused the token request"))' "unlinked person refused by Keycloak"
echo PASS
