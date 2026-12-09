#!/bin/sh
# Builds the wag CLI and writes the example issuer's JWK Set. Run once from
# the repository checkout; every example uses these files. Needs Go.
set -eu
cd "$(dirname "$0")"
mkdir -p bin
CGO_ENABLED=0 go build -o bin/wag ../../cmd/wag
# The example issuer: wag-gateway's mock issuer, in the format Anthropic
# documents for Claude Managed Agents. Its key is derived from the seed "demo".
./bin/wag mint -seed demo -iss https://agents.example.com/issuers/iss_demo -print-jwks > issuer-jwks.json
# The example enterprise identity provider (People, ID-JAG): a mock, its key
# derived from the seed "idp". Not a real identity provider.
./bin/wag mint-idjag -seed idp -iss https://idp.example.com -print-jwks > idp-jwks.json
# The secret of the example client desk-agent (people examples): random, made
# once per checkout, never committed. Mode 0644 so the gateway container
# (user nonroot) can read it through the read-only mount; example use only.
if [ ! -s desk-agent-secret ]; then
  (umask 077; openssl rand -hex 32 > desk-agent-secret.tmp)
  chmod 0644 desk-agent-secret.tmp && mv desk-agent-secret.tmp desk-agent-secret
fi
echo "built bin/wag, issuer-jwks.json, idp-jwks.json and desk-agent-secret"
