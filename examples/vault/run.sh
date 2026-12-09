#!/usr/bin/env bash
# Runs the example end to end and checks each step. Stack must be up.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
wait_for "the gateway" curl -sf $GATEWAY/healthz
wait_for "vault-setup" sh -c "docker compose logs vault-setup | grep -q 'vault configured'"

echo "== exchange a grant for a Vault token"
mint_grant && get_token http://vault:8200
expect '.status == 200 and (.body.access_token | startswith("hvs."))' "got a Vault token"
VT=$(cat token.txt)

echo "== the token belongs to the agent and carries only demo-read"
curl -s -H "X-Vault-Token: $VT" $VAULT/v1/auth/token/lookup-self | jq '.data | {display_name, policies, ttl}' | tee .last.json
expect '.policies == ["default","demo-read"] and .ttl <= 300' "policies and TTL"

echo "== it can read the secret"
curl -s -H "X-Vault-Token: $VT" $VAULT/v1/secret/data/demo/db | jq '.data.data' | tee .last.json
expect '.password == "correct-horse-battery-staple"' "secret read"

echo "== but not write it"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-Vault-Token: $VT" -d '{"data":{"password":"x"}}' $VAULT/v1/secret/data/demo/db)
echo "HTTP $code"; [ "$code" = 403 ] && echo "ok: write refused by Vault"

echo "== a replayed grant gets nothing"
get_token http://vault:8200
expect '.status == 400 and .body.error == "invalid_grant"' "replay refused"
echo PASS
