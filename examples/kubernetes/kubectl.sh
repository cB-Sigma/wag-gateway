#!/usr/bin/env bash
# kubectl against the example API server. As the agent: ./kubectl.sh --token "$(cat token.txt)" ...
# As the example's admin: ./kubectl.sh --admin ...
cd "$(dirname "$0")"
args=(--server https://localhost:6443 --certificate-authority tls/ca.crt)
if [ "${1:-}" = --admin ]; then shift; args+=(--token "$(cut -d, -f1 auth/admin-token.csv)"); fi
exec kubectl "${args[@]}" "$@"
