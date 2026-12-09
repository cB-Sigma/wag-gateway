#!/usr/bin/env bash
# Stops the stack and removes the generated TLS files, tokens and config.
cd "$(dirname "$0")"
docker compose down -v
rm -rf tls auth
