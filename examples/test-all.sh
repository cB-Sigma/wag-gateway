#!/usr/bin/env bash
# Starts each runnable example from scratch, runs its checks and stops it.
# Usage: ./test-all.sh [example...]   (WAG_IMAGE selects the gateway image)
set -euo pipefail
cd "$(dirname "$0")"
./common/setup.sh
examples=("$@"); [ ${#examples[@]} -gt 0 ] || examples=(vault openbao ssh-certs keycloak hydra mcp-server)
for ex in "${examples[@]}"; do
  echo "######## $ex"
  [ -x "$ex/build.sh" ] && "$ex/build.sh"
  (cd "$ex" && docker compose up -d --quiet-pull)
  if ! "$ex/run.sh"; then
    (cd "$ex" && docker compose logs --tail 50); (cd "$ex" && docker compose down -v); exit 1
  fi
  (cd "$ex" && docker compose down -v)
done
echo "all examples passed: ${examples[*]}"
