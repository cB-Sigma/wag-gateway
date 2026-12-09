#!/usr/bin/env bash
# Runs the example end to end and checks each step. Stack must be up.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
wait_for "the gateway" curl -sf $GATEWAY/healthz
wait_for "OPA" curl -sf http://localhost:8181/health

echo "== OPA allows agent_011demo: token issued"
mint_grant && get_token https://reports.example.test
expect '.status == 200 and .body.scope == "reports:read"' "token for the reports API"

echo "== another agent of the same workspace: the gateway's rule allows it, OPA does not"
wag mint -seed demo -iss "$ISSUER" -sub "${AGENT%agent_011demo}agent_other" -aud "$GATEWAY" \
  -claim workspace=wrkspc_demo -claim agent_id=agent_other -claim tenant=iss_demo > grant.jwt
get_token https://reports.example.test
expect '.status == 400 and .body.error == "invalid_grant"' "refused by OPA"

echo "== OPA is down: refused (fail closed, retryable 503)"
docker compose stop opa >/dev/null 2>&1
mint_grant && get_token https://reports.example.test
expect '.status == 503 and .body.error == "temporarily_unavailable"' "refused while OPA is unreachable"
docker compose start opa >/dev/null 2>&1
echo PASS
