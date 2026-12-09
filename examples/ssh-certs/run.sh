#!/usr/bin/env bash
# Runs the example end to end and checks each step. Stack must be up.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
wait_for "the gateway" curl -sf $GATEWAY/healthz
wait_for "vault-setup" sh -c "docker compose logs vault-setup | grep -q 'vault configured'"
wait_for "sshd" sh -c "ssh-keyscan -p 2222 localhost | grep -q ssh"
rm -f agent_key agent_key.pub agent_key-cert.pub cert.json

echo "== a fresh key pair for the agent"
ssh-keygen -q -t ed25519 -N '' -C agent -f agent_key

echo "== exchange a grant for a token for the signing endpoint"
mint_grant && get_token https://ssh.example.test/sign
expect '.status == 200' "got a token for /ssh/sign"

echo "== have the public key signed"
jq -n --arg k "$(cat agent_key.pub)" '{public_key: $k, principals: ["deploy"]}' |
  curl -s -H "Authorization: Bearer $(cat token.txt)" -d @- $GATEWAY/ssh/sign > cert.json
jq '{principals, valid_before, key_id}' cert.json | tee .last.json
expect '.principals == ["deploy"] and (.key_id | endswith("agent_011demo"))' "certificate for deploy"
jq -r .certificate cert.json > agent_key-cert.pub
ssh-keygen -L -f agent_key-cert.pub

echo "== log in with it"
out=$(ssh -i agent_key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
  deploy@localhost 'echo "logged in as $(whoami) on $(hostname)"')
echo "$out"; [[ $out == "logged in as deploy"* ]] && echo "ok: SSH login with the certificate"

echo "== a token for another resource cannot get certificates"
mint_grant && get_token https://tickets.example.test >/dev/null
code=$(jq -n --arg k "$(cat agent_key.pub)" '{public_key: $k}' |
  curl -s -o .last.json -w '%{http_code}' -H "Authorization: Bearer $(cat token.txt)" -d @- $GATEWAY/ssh/sign)
echo "HTTP $code"; cat .last.json; echo
[ "$code" = 401 ] || [ "$code" = 403 ] || { echo "FAIL: expected a refusal"; exit 1; }
echo "ok: token for https://tickets.example.test refused"
echo PASS
