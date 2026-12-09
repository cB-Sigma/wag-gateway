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
# An example enterprise identity provider for people (ID-JAG, examples/aws),
# key derived from the seed "corp", and a client secret for the client
# acting for them (random, never committed; readable by the gateway
# container's non-root user, as it is a local demo).
./bin/wag mint -seed corp -iss https://idp.example.com -print-jwks > idp-jwks.json
[ -s client-secret ] || od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > client-secret
chmod 644 client-secret
echo "built bin/wag, issuer-jwks.json, idp-jwks.json and client-secret"
