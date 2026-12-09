#!/usr/bin/env bash
# Configures Hydra through its admin API (run on the host after
# `docker compose up -d`; needs curl and jq): a confidential client for the
# gateway with the jwt-bearer grant, and trust relationships for the gateway's
# issuer and current public key, one per subject (agent or person). Rerun it when the gateway's key changes (this
# example's gateway generates a new key at every start).
set -euo pipefail
ADMIN=http://localhost:4445
until curl -sf http://localhost:8080/jwks.json >/dev/null && curl -sf $ADMIN/health/ready >/dev/null; do sleep 1; done

curl -s -o /dev/null -X DELETE $ADMIN/admin/clients/wag-gateway
curl -sf -X POST $ADMIN/admin/clients -H 'Content-Type: application/json' -d '{
  "client_id": "wag-gateway",
  "client_secret": "example-client-secret-not-for-production",
  "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
  "token_endpoint_auth_method": "client_secret_basic",
  "scope": "tickets:read",
  "access_token_strategy": "jwt"
}' | jq -c '{client_id, grant_types}'

# Trust the gateway's re-signed assertions, one trust relationship per subject:
# the demo agent and the person alice (not bob). Never allow_any_subject: Hydra
# would then issue a token for any subject the gateway's key signs.
AGENT_SUB="demo:wimse://agents.example.com/issuers/iss_demo/agent/agent_011demo"
curl -s http://localhost:8080/jwks.json | jq -c '.keys[0]' | while read -r jwk; do
  for sub in "$AGENT_SUB" "person@corp:alice"; do
    jq -n --argjson jwk "$jwk" --arg sub "$sub" --arg exp "$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)" '{
      issuer: "http://localhost:8080", jwk: $jwk, subject: $sub,
      scope: ["tickets:read"], expires_at: $exp}' |
      curl -sf -X POST $ADMIN/admin/trust/grants/jwt-bearer/issuers -H 'Content-Type: application/json' -d @- |
      jq -c '{issuer, subject, scope}'
  done
done
echo "hydra configured"
