#!/bin/sh
# Configures the dev Vault: an SSH CA, and JWT auth that lets the gateway
# itself (sub "gateway") sign certificates with the "agents" role.
set -eu
until vault status >/dev/null 2>&1; do sleep 1; done

vault auth enable jwt || true
vault write auth/jwt/config jwks_url=http://gateway:8080/jwks.json bound_issuer=http://localhost:8080
vault policy write ssh-sign - <<'P'
path "ssh/sign/agents" { capabilities = ["update"] }
P
vault write auth/jwt/role/wag-gateway - <<'J'
{"role_type": "jwt", "user_claim": "sub", "bound_subject": "gateway", "bound_audiences": ["vault-gateway"],
 "bound_claims": {"wag_gateway": true}, "token_policies": ["ssh-sign"], "token_ttl": "10m"}
J

vault secrets enable ssh || true
vault write ssh/config/ca generate_signing_key=true || true
# allow_user_key_ids keeps the gateway's key ID (the agent's identity) in the certificate.
vault write ssh/roles/agents - <<'J'
{"key_type": "ca", "allow_user_certificates": true, "allowed_users": "deploy", "default_user": "deploy",
 "allow_user_key_ids": true, "ttl": "5m", "max_ttl": "10m", "default_extensions": {"permit-pty": ""}}
J
echo "vault configured"
