#!/usr/bin/env bash
# Creates what the stack needs, in tls/ and auth/ (both git-ignored):
# a local CA, TLS certificates for the gateway and the API server, the API
# server's service account key, an admin token, and the API server's
# structured authentication configuration, which trusts the gateway's issuer.
# Needs openssl. Then: docker compose up -d && ./run.sh
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p tls auth
cert() { # name SANs
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout "tls/$1.key" -out "tls/$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$2" > "tls/$1.ext"
  openssl x509 -req -in "tls/$1.csr" -CA tls/ca.crt -CAkey tls/ca.key -CAcreateserial -days 7 -extfile "tls/$1.ext" \
    -out "tls/$1.crt" 2>/dev/null
  chmod 644 "tls/$1.key"   # read by non-root containers; local example only
}
if [ ! -f tls/sa.pub ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=wag example CA" \
    -keyout tls/ca.key -out tls/ca.crt 2>/dev/null
  cert gateway "DNS:wag-gateway,DNS:localhost"
  cert apiserver "DNS:localhost,DNS:apiserver,IP:127.0.0.1"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out tls/sa.key 2>/dev/null
  openssl pkey -in tls/sa.key -pubout -out tls/sa.pub
  chmod 644 tls/sa.key
fi
if [ ! -f auth/admin-token.csv ]; then
  printf '%s,example-admin,example-admin,system:masters\n' "$(openssl rand -hex 24)" > auth/admin-token.csv
fi
{
  cat <<'YAML'
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://wag-gateway:8443               # the gateway's issuer; must equal iss
      audiences: [https://kubernetes.example.test] # the resource agents ask the gateway for
      certificateAuthority: |
YAML
  sed 's/^/        /' tls/ca.crt
  cat <<'YAML'
    claimValidationRules:
      - expression: "claims.wag.registration == 'demo'"
        message: only agents of the demo registration
    claimMappings:
      username:
        expression: "'wag:' + claims.sub"            # wag:demo:wimse://.../agent/agent_011demo
      groups:
        expression: "has(claims.wag.workspace) ? ['wag:workspace:' + claims.wag.registration + ':' + claims.wag.workspace] : []"
      uid:
        expression: "claims.sub"
      extra:
        - key: wag-gateway.example/policy
          valueExpression: "claims.wag.policy"
    userValidationRules:
      - expression: "!user.username.startsWith('system:')"
        message: agents cannot take system identities
YAML
} > auth/authentication-config.yaml
echo "kubernetes example configured (tls/, auth/)"
