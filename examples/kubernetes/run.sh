#!/usr/bin/env bash
# Runs the example end to end and checks each step. ./setup.sh must have run
# and the stack must be up. Needs kubectl.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
export GATEWAY=https://wag-gateway:8443        # the issuer: the grant's audience and the tokens' iss
export GATEWAY_URL=https://localhost:8443      # where this script reaches it
export SSL_CERT_FILE=$PWD/tls/ca.crt           # the example CA (for wag)
wait_for "the gateway" curl -sf --cacert tls/ca.crt $GATEWAY_URL/healthz
wait_for "the API server" ./kubectl.sh --admin get --raw /readyz
./kubectl.sh --admin apply -f rbac.yaml >/dev/null

echo "== exchange a grant for a gateway token whose audience is the API server"
mint_grant && get_token https://kubernetes.example.test
expect '.status == 200' "got a token"
claims '{iss, sub, aud, wag: (.wag | {registration, policy, workspace})}'

echo "== the API server authenticates the agent from the token's claims"
./kubectl.sh --token "$(cat token.txt)" auth whoami -o json | jq '.status.userInfo' | tee .last.json
expect '(.username | startswith("wag:demo:wimse://")) and (.groups | index("wag:workspace:demo:wrkspc_demo"))' "user and group mapped"

echo "== RBAC lets it read its ConfigMap"
./kubectl.sh --token "$(cat token.txt)" -n agents get configmap agent-settings -o jsonpath='{.data.greeting}{"\n"}'

echo "== and nothing else"
out=$(./kubectl.sh --token "$(cat token.txt)" -n kube-system get secrets 2>&1 || true); echo "$out"
if grep -q Forbidden <<<"$out"; then
  echo "ok: secrets forbidden"
else
  echo "FAIL: expected Forbidden"; exit 1
fi

echo "== a gateway token for another audience is rejected by the API server"
mint_grant && get_token https://other-api.example.test >/dev/null
out=$(./kubectl.sh --token "$(cat token.txt)" auth whoami 2>&1 || true); echo "$out"
if grep -q Unauthorized <<<"$out"; then
  echo "ok: wrong audience unauthorized"
else
  echo "FAIL: expected Unauthorized"; exit 1
fi
echo PASS
