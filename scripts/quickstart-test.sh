#!/usr/bin/env bash
# Runs docs/quickstart.md step by step and checks every answer it shows.
# The configurations come from the page itself (the yaml block after
# "Save as `<file>`:"), so the page and this test can't drift apart.
#
#   scripts/quickstart-test.sh                     # the commands in ./bin (make build)
#   WAG_BIN=~/.local/bin scripts/quickstart-test.sh
#   QUICKSTART_INSTALL=1 scripts/quickstart-test.sh   # step 1 as written: the install script, latest release
#   QUICKSTART_IMAGE=ghcr.io/cb-sigma/wag-gateway:latest scripts/quickstart-test.sh
#                                                  # step 3's container variant for the gateway
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
page=$root/docs/quickstart.md
work=$(mktemp -d)
gw_pid=
cleanup() {
	[ -n "$gw_pid" ] && kill "$gw_pid" 2>/dev/null || true
	[ -n "${QUICKSTART_IMAGE:-}" ] && docker rm -f wag-gateway-quickstart >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; [ -f "$work/gateway.log" ] && tail -20 "$work/gateway.log" >&2; exit 1; }
ok() { echo "ok   $*"; }

# 1. Install
if [ -n "${QUICKSTART_INSTALL:-}" ]; then
	BINDIR=$work/bin sh "$root/scripts/install.sh"
	bin=$work/bin
else
	bin=${WAG_BIN:-$root/bin}
fi
export PATH="$bin:$PATH"
for c in wag-gateway wag wag-conformance; do
	[ -x "$bin/$c" ] || fail "$bin/$c not found (run make build, or set WAG_BIN)"
done
ok "install: $(wag-gateway version)"

# The yaml block that follows "Save as `$1`:" in the page.
config_from_page() {
	awk -v want="Save as \`$1\`:" '
		index($0, want) == 1 { found = 1; next }
		found && /^```yaml/ { on = 1; next }
		on && /^```/ { exit }
		on { print }
	' "$page"
}

wait_ready() {
	for _ in $(seq 50); do
		if [ -n "$gw_pid" ] && ! kill -0 "$gw_pid" 2>/dev/null; then
			fail "the gateway exited"
		fi
		curl -fsS -m 2 -o /dev/null "http://127.0.0.1:8080/readyz" 2>/dev/null && return 0
		sleep 0.2
	done
	fail "the gateway did not become ready"
}

serve() { # $1: config file
	if (exec 3<>/dev/tcp/127.0.0.1/8080) 2>/dev/null; then
		fail "something already listens on 127.0.0.1:8080; stop it first"
	fi
	if [ -n "${QUICKSTART_IMAGE:-}" ]; then
		docker rm -f wag-gateway-quickstart >/dev/null 2>&1 || true
		chmod a+rx "$work" && chmod a+r "$work"/*
		docker run --rm -d --name wag-gateway-quickstart -p 127.0.0.1:8080:8080 -e WAG_LISTEN=:8080 \
			-v "$work:/quickstart:ro" -w /quickstart "$QUICKSTART_IMAGE" serve -config "$1" >/dev/null
	else
		wag-gateway serve -config "$1" 2>"$work/gateway.log" &
		gw_pid=$!
	fi
	wait_ready
}

stop() {
	if [ -n "${QUICKSTART_IMAGE:-}" ]; then
		docker logs wag-gateway-quickstart >"$work/gateway.log" 2>&1 || true
		docker rm -f wag-gateway-quickstart >/dev/null
	else
		kill "$gw_pid"
		wait "$gw_pid" 2>/dev/null || true
		gw_pid=
	fi
}

cd "$work"

# 2. A signing key and a mock issuer
wag-gateway keygen >signing.pem
wag mint -seed quickstart -print-jwks >issuer-jwks.json
ok "signing key and mock issuer keys"

# 3. Configure
# shellcheck disable=SC2094 # reads the page, not gateway.yaml
config_from_page gateway.yaml >gateway.yaml
[ -s gateway.yaml ] || fail "no gateway.yaml block in $page"
[ "$(wag-gateway check -config gateway.yaml 2>/dev/null)" = "configuration OK" ] || fail "wag-gateway check: $(wag-gateway check -config gateway.yaml 2>&1)"
ok "wag-gateway check"
serve gateway.yaml
ok "gateway serving${QUICKSTART_IMAGE:+ in $QUICKSTART_IMAGE}"

# 4. Get a token
mint() { wag mint -seed quickstart -aud https://wag.example.com -claim workspace=wrkspc_demo "$@"; }
redeem() { wag redeem -json "$@" http://127.0.0.1:8080/token || true; }

mint >grant.jwt
out=$(redeem -resource https://mcp.example.com/mcp <grant.jwt)
[ "$(jq -r .status <<<"$out")" = 200 ] || fail "token: $out"
[ "$(jq -r '.body.scope + " " + (.body.expires_in|tostring) + " " + .body.token_type' <<<"$out")" = "tickets:read 300 Bearer" ] ||
	fail "token response: $out"
claims=$(jq -r .body.access_token <<<"$out" | jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson')
want='{"iss":"https://wag.example.com","sub":"mock:wimse://wip.example.com/issuers/test/agent/agent_1","aud":"https://mcp.example.com/mcp","client_id":"wag:mock","scope":"tickets:read","workspace":"wrkspc_demo","policy":"quickstart"}'
got=$(jq -c '{iss, sub, aud, client_id, scope, workspace: .wag.workspace, policy: .wag.policy}' <<<"$claims")
[ "$got" = "$want" ] || fail "token claims: $got"
ok "token issued, claims as on the page"

# 5. Watch it refuse
refused() { # $1: expected error, $2: words in the description, then the redeem output
	local err desc
	err=$(jq -r .body.error <<<"$3")
	desc=$(jq -r .body.error_description <<<"$3")
	[ "$err" = "$1" ] && [[ $desc == *"$2"* ]] || fail "want $1 ($2), got: $3"
	ok "refused: $1: $desc"
}
refused invalid_grant "already been used" "$(redeem -resource https://mcp.example.com/mcp <grant.jwt)"
refused invalid_grant "no policy allows" "$(wag mint -seed quickstart -aud https://wag.example.com -claim workspace=wrkspc_other | redeem -resource https://mcp.example.com/mcp)"
refused invalid_target "requested resource" "$(mint | redeem -resource https://other.example.com)"
refused invalid_scope "scope is not allowed" "$(mint | redeem -resource https://mcp.example.com/mcp -scope admin)"
refused invalid_grant "signature is invalid" "$(wag mint -seed attacker -aud https://wag.example.com -claim workspace=wrkspc_demo | redeem -resource https://mcp.example.com/mcp)"
refused invalid_grant "expired" "$(mint -offset -2m | redeem -resource https://mcp.example.com/mcp)"
stop
if ! grep -q '"msg":"token issued"' "$work/gateway.log" || ! grep -q '"msg":"token refused"' "$work/gateway.log"; then
	fail "the gateway log has no token issued / token refused lines"
fi
ok "gateway log has token issued and token refused"

# 6. Optional: the conformance suite
# shellcheck disable=SC2094 # reads the page, not dev.yaml
config_from_page dev.yaml >dev.yaml
[ -s dev.yaml ] || fail "no dev.yaml block in $page"
serve dev.yaml
if [ -n "${QUICKSTART_IMAGE:-}" ]; then
	# The gateway in its container fetches the mock issuer's keys from 127.0.0.1:9000, so the suite runs in the
	# same network namespace.
	conf=(docker run --rm --network container:wag-gateway-quickstart --entrypoint wag-conformance "$QUICKSTART_IMAGE")
else
	conf=(wag-conformance)
fi
summary=$("${conf[@]}" \
	-issuer-url http://127.0.0.1:9000/issuers/mock -listen 127.0.0.1:9000 -wait 3s \
	-token-endpoint http://127.0.0.1:8080/token -audience http://127.0.0.1:8080 \
	-resource https://mcp.example.com/mcp -scope read -disallowed-scope admin \
	-claim workspace=wrkspc_demo 2>&1 | tail -1) || true
stop
# shellcheck disable=SC2016 # literal backquotes
want=$(grep -o 'It ends with `[^`]*`' "$page" | sed 's/.*`\(.*\)`/\1/') || true
[ -n "$want" ] || fail "no \"It ends with \`...\`\" line in $page"
[[ $summary == *"$want"* ]] || fail "conformance: want \"$want\", got \"$summary\""
ok "conformance: $summary"

echo PASS
