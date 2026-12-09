#!/bin/sh
# Configures the dev OpenBao server: JWT auth that trusts wag-gateway's keys, a role for
# the agents of workspace wrkspc_demo, and a KV secret they may read.
set -eu
until bao status >/dev/null 2>&1; do sleep 1; done

bao auth enable jwt || true
# The gateway signs a short JWT per agent (aud "vault") and logs in with it.
bao write auth/jwt/config jwks_url=http://gateway:8080/jwks.json bound_issuer=http://localhost:8080

bao policy write demo-read - <<'P'
path "secret/data/demo/*" { capabilities = ["read"] }
P
# Agents of workspace wrkspc_demo get a 5-minute, non-renewable, read-only token.
bao write auth/jwt/role/wag-agents - <<'J'
{"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["vault"],
 "bound_claims": {"wag_workspace": "wrkspc_demo", "wag_gateway": false},
 "token_policies": ["demo-read"], "token_ttl": "5m", "token_explicit_max_ttl": "5m"}
J

bao kv put secret/demo/db password=correct-horse-battery-staple
echo "openbao configured"
