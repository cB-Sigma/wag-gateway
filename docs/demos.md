# Demos

Three short narrated walkthroughs, each about two to three minutes long. They are recorded against the
[integration examples](examples.md), so every command shown can be run from `examples/`.

!!! note "What is real and what is not"
    Vault, OpenSSH, Keycloak, the MCP server and the gateway are the real software, running in Docker Compose. The
    **grants are not from Anthropic**: they come from wag-gateway's mock issuer (`wag mint`), which signs them in the
    format Anthropic documents for Claude Managed Agents. The terminal output was captured from real runs of the
    commands and replayed in a terminal view; the narration is synthesised. No Anthropic or Microsoft interface appears.

## 1. Vault token and SSH certificate

<video controls playsinline preload="metadata" poster="../media/video/vault-ssh-poster.jpg" width="100%">
  <source src="../media/video/vault-ssh.mp4" type="video/mp4">
  <track kind="captions" src="../media/video/vault-ssh.vtt" srclang="en" label="English" default>
</video>

An agent exchanges a grant for a real Vault token. The token is named after the agent, carries only the `demo-read`
policy, can read the secret, and Vault refuses a write. The agent then gets an SSH certificate signed by Vault's CA
and logs into an OpenSSH server that has never seen its key.

Reproduce: [examples/vault](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/vault), then
[examples/ssh-certs](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/ssh-certs).

```sh
cd examples && ./common/setup.sh
cd vault && docker compose up -d && . ../common/agent-env.sh
mint_grant && wag decode -aud $GATEWAY < grant.jwt
get_token http://vault:8200
curl -s -H "X-Vault-Token: $(cat token.txt)" $VAULT/v1/secret/data/demo/db | jq .data.data
docker compose down -v

cd ../ssh-certs && docker compose up -d
ssh-keygen -q -t ed25519 -N '' -f agent_key
mint_grant && get_token https://ssh.example.test/sign
jq -n --arg k "$(cat agent_key.pub)" '{public_key: $k, principals: ["deploy"]}' |
  curl -s -H "Authorization: Bearer $(cat token.txt)" -d @- $GATEWAY/ssh/sign | jq -r .certificate > agent_key-cert.pub
ssh -i agent_key -p 2222 deploy@localhost
```

## 2. Gateway-signed token into an MCP server, and Keycloak

<video controls playsinline preload="metadata" poster="../media/video/mcp-keycloak-poster.jpg" width="100%">
  <source src="../media/video/mcp-keycloak.mp4" type="video/mp4">
  <track kind="captions" src="../media/video/mcp-keycloak.vtt" srclang="en" label="English" default>
</video>

The MCP server answers 401 with its protected resource metadata, which names the gateway. The agent gets a
gateway-signed RFC 9068 token with scope `tickets:read`, and the server's `whoami` tool names the agent. Then, with
the Keycloak example, the gateway uses Keycloak's JWT authorization grant, and Keycloak issues a token to the Keycloak
user linked to the agent.

Reproduce: [examples/mcp-server](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/mcp-server) and
[examples/keycloak](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/keycloak); each has a `run.sh` with the
same steps.

## 3. Forged, replayed and expired grants

<video controls playsinline preload="metadata" poster="../media/video/refusals-poster.jpg" width="100%">
  <source src="../media/video/refusals.mp4" type="video/mp4">
  <track kind="captions" src="../media/video/refusals.vtt" srclang="en" label="English" default>
</video>

Against the MCP server example: a replayed grant, an expired one, one signed with an attacker's key, one with an
edited claim, one made out to another server, one asking for a resource no policy allows, and one from an uncovered
workspace. Each is refused with a clear error and a logged reason code.

```sh
cd examples/mcp-server && ./build.sh && docker compose up -d && . ../common/agent-env.sh
mint_grant && get_token $MCP && get_token $MCP              # second use: replay
mint_grant -offset -10m && get_token $MCP                    # expired
wag mint -seed attacker -iss $ISSUER -sub $AGENT -aud $GATEWAY > grant.jwt && get_token $MCP   # forged
mint_grant && tamper workspace=wrkspc_prod && get_token $MCP # tampered
mint_grant -aud https://other-as.example && get_token $MCP   # wrong audience
mint_grant && get_token https://payroll.example/api          # no policy for the resource
docker compose logs gateway --no-log-prefix | jq -c 'select(.msg == "token refused") | {reason, actor}'
```
