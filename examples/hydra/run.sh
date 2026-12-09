#!/usr/bin/env bash
# Runs the example end to end and checks each step. Stack must be up and
# ./hydra-setup.sh must have run (run.sh runs it if Hydra has no client yet).
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
wait_for "the gateway" curl -sf $GATEWAY/healthz
wait_for "Hydra" curl -sf http://localhost:4445/health/ready
curl -sf http://localhost:4445/admin/clients/wag-gateway >/dev/null || ./hydra-setup.sh

echo "== exchange a grant for a Hydra token"
mint_grant && get_token https://tickets.example.test
expect '.status == 200 and .body.scope == "tickets:read"' "got a token with scope tickets:read"

echo "== Hydra issued it, for this agent"
claims '{iss, sub, client_id, scp, exp}' | tee .last.json
expect '.iss == "http://localhost:4444" and .sub == "demo:" + env.AGENT' "Hydra token for the agent"

echo "== Hydra's introspection agrees"
curl -s -d "token=$(cat token.txt)" http://localhost:4445/admin/oauth2/introspect | jq '{active, sub, scope}' | tee .last.json
expect '.active == true' "token is active"

echo "== a replayed grant gets nothing"
get_token https://tickets.example.test
expect '.status == 400 and .body.error == "invalid_grant"' "replay refused"

echo "== people (ID-JAG): desk-agent acting for alice gets a Hydra token for alice"
mint_idjag 00u-alice -resource https://tickets.example.test && get_person_token https://tickets.example.test
expect '.status == 200 and .body.scope == "tickets:read"' "got a token for a person"
claims '{iss, sub, client_id, scp, exp}' | tee .last.json
expect '.iss == "http://localhost:4444" and .sub == "person@corp:alice"' "Hydra token whose subject is alice"
curl -s -d "token=$(cat token.txt)" http://localhost:4445/admin/oauth2/introspect | jq '{active, sub, scope}' | tee .last.json
expect '.active == true and .sub == "person@corp:alice"' "token is active"

echo "== bob is linked at the gateway but Hydra has no trust relationship for him"
mint_idjag 00u-bob -resource https://tickets.example.test && get_person_token https://tickets.example.test
expect '.status == 400 and .body.error == "invalid_grant" and (.body.error_description | test("refused the token request"))' "unlinked person refused by Hydra"
echo PASS
