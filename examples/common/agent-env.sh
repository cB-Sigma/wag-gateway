# Shell helpers for playing the agent in the examples. Source it from an
# example directory: . ../common/agent-env.sh
COMMON="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export PATH="$COMMON/bin:$PATH"
export GATEWAY=http://localhost:8080 VAULT=http://localhost:8200 MCP=http://localhost:9000/mcp
# The example issuer: wag-gateway's mock issuer, signing grants in the format
# Anthropic documents for Claude Managed Agents (not Anthropic's issuer).
export ISSUER=https://agents.example.com/issuers/iss_demo
export AGENT=wimse://agents.example.com/issuers/iss_demo/agent/agent_011demo

# mint_grant [extra wag mint flags]: a grant for the demo agent, to grant.jwt
mint_grant() {
  wag mint -seed demo -iss "$ISSUER" -sub "$AGENT" -aud "$GATEWAY" \
    -claim workspace=wrkspc_demo -claim agent_id=agent_011demo -claim tenant=iss_demo "$@" > grant.jwt
}

# People (ID-JAG): the example identity provider (a mock, keys from
# setup.sh) and the client desk-agent that acts for people.
export IDP=https://idp.example.com CLIENT=desk-agent

# mint_idjag SUB [extra wag mint-idjag flags]: an ID-JAG for the person SUB at
# the example identity provider, for the client desk-agent, to grant.jwt
mint_idjag() {
  local sub=$1; shift
  wag mint-idjag -seed idp -iss "$IDP" -sub "$sub" -aud "$GATEWAY" -client-id "$CLIENT" "$@" 2> >(grep -v 'anyone who knows the seed' >&2) > grant.jwt
}

# get_person_token RESOURCE: like get_token, authenticating as desk-agent
# (client_secret_basic; wag redeem reads the secret from the file setup.sh
# generated, so it never appears in a command line)
get_person_token() {
  [ -s "$COMMON/desk-agent-secret" ] || { echo "FAIL: run ../common/setup.sh first (no desk-agent-secret)"; exit 1; }
  get_token "$1" -client-id "$CLIENT" -client-secret-file "$COMMON/desk-agent-secret"
}

# get_token RESOURCE [extra wag redeem flags]: presents grant.jwt at the gateway,
# saves the token to token.txt. GATEWAY is the gateway's issuer (the grant's
# audience); set GATEWAY_URL when it is reached at another address.
get_token() {
  wag redeem -json -resource "$1" "${@:2}" "${GATEWAY_URL:-$GATEWAY}/token" < grant.jwt > .last.json || true  # non-zero on refusal
  jq '{status} + (.body | if .access_token then .access_token |= (.[:22] + "...") else . end
    | if .aws_credentials then .aws_credentials |= (.SecretAccessKey = "(hidden)" | .SessionToken |= .[:16] + "...") else . end)' .last.json
  jq -r '.body.access_token // empty' .last.json > token.txt
}

# claims: decodes the payload of the JWT in token.txt
claims() {
  cut -d. -f2 token.txt | tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' | base64 -d | jq "${1:-.}"
}

# tamper name=value: rewrites one claim of grant.jwt, keeping the original signature
tamper() {
  IFS=. read -r h p s < grant.jwt
  p=$(printf '%s' "$p" | tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' | base64 -d |
    jq -c --arg k "${1%%=*}" --arg v "${1#*=}" '.[$k] = $v' | base64 -w0 | tr '/+' '_-' | tr -d =)
  echo "$h.$p.$s" > grant.jwt
}

# expect JQ_FILTER DESCRIPTION: fails the example unless .last.json matches
expect() {
  if jq -e "$1" .last.json >/dev/null; then echo "ok: $2"; else echo "FAIL: $2"; cat .last.json; exit 1; fi
}

# wait_for DESCRIPTION COMMAND...: retries COMMAND for up to 3 minutes
wait_for() {
  local what=$1; shift
  for _ in $(seq 180); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  echo "FAIL: timed out waiting for $what"; exit 1
}
