#!/bin/sh
# Builds the example MCP server (a static binary the compose file mounts).
set -eu
cd "$(dirname "$0")"
CGO_ENABLED=0 go build -o bin/mcp-server ./server
