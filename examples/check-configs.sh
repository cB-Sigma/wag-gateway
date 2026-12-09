#!/usr/bin/env bash
# Runs `wag-gateway check` on the configuration-only examples (entra, gcp),
# with a throwaway ES256 signing key in place of their secret file.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/key.pem" 2>/dev/null
CGO_ENABLED=0 go build -o "$tmp/wag-gateway" ../cmd/wag-gateway
for ex in entra gcp; do
  sed "s|/run/secrets/wag-signing-key.pem|$tmp/key.pem|" "$ex/gateway.yaml" > "$tmp/$ex.yaml"
  printf '%s: ' "$ex"; "$tmp/wag-gateway" check -config "$tmp/$ex.yaml" 2>&1 | tail -1
done
