#!/usr/bin/env bash
# Configures Hydra through its admin API (run on the host after
# `docker compose up -d`; needs curl and jq): a confidential client for the
# gateway with the jwt-bearer grant, and a trust relationship for the gateway's
# issuer and current public key. Rerun it when the gateway's key changes (this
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

# Trust the gateway's re-signed assertions: any subject (one per agent), scope tickets:read.
curl -s http://localhost:8080/jwks.json | jq -c '.keys[0]' | while read -r jwk; do
  jq -n --argjson jwk "$jwk" --arg exp "$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)" '{
    issuer: "http://localhost:8080", jwk: $jwk, allow_any_subject: true,
    scope: ["tickets:read"], expires_at: $exp}' |
    curl -sf -X POST $ADMIN/admin/trust/grants/jwt-bearer/issuers -H 'Content-Type: application/json' -d @- |
    jq -c '{issuer, allow_any_subject, scope}'
done
echo "hydra configured"
