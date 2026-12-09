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
# The example enterprise identity provider for people (ID-JAG): a mock, its
# key derived from the public seed "idp". Not a real identity provider.
./bin/wag mint-idjag -seed idp -iss https://idp.example.com -print-jwks > idp-jwks.json
# The secret of the example client acting for people (desk-agent): random,
# made once per checkout, never committed. Mode 0604: you (run.sh) read and
# write it; the gateway container's non-root user (uid 65532, not you, not
# your group) reads it through the bind mount as "other". No group access.
[ -s client-secret ] || (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > client-secret)
chmod 604 client-secret
echo "built bin/wag, issuer-jwks.json, idp-jwks.json and client-secret"
