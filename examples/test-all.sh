#!/usr/bin/env bash
# Starts each runnable example from scratch, runs its checks and stops it.
# Usage: ./test-all.sh [example...]   (WAG_IMAGE selects the gateway image)
set -euo pipefail
cd "$(dirname "$0")"
./common/setup.sh
./check-configs.sh
examples=("$@"); [ ${#examples[@]} -gt 0 ] || examples=(vault openbao ssh-certs keycloak hydra mcp-server aws kubernetes opa)
for ex in "${examples[@]}"; do
  echo "######## $ex"
  if [ -x "$ex/build.sh" ]; then "$ex/build.sh"; fi
  if [ -x "$ex/setup.sh" ]; then "$ex/setup.sh"; fi
  (cd "$ex" && docker compose up -d --quiet-pull)
  if ! "$ex/run.sh"; then
    (cd "$ex" && docker compose logs --tail 50); (cd "$ex" && docker compose down -v); exit 1
  fi
  (cd "$ex" && docker compose down -v)
  if [ -x "$ex/teardown.sh" ]; then "$ex/teardown.sh" >/dev/null 2>&1; fi
done
echo "all examples passed: ${examples[*]}"
