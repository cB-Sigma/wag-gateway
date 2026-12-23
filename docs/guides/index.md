# Guides by scenario

Each guide is complete for one scenario: the whole gateway configuration, what to set up on the other system, a test
with the `wag` command-line tool, and what success and failure look like. The [backend pages](../backends/index.md)
are the reference behind them; the [configuration reference](../reference/configuration.md) lists every setting.

Every complete configuration in these guides is checked by the test suite with the same code as
`wag-gateway check`; snippets marked `# fragment` are partial on purpose.

## Where do the grants come from?

| Scenario | Guide |
| --- | --- |
| Agents on Claude Managed Agents | [Claude Managed Agents](claude-managed-agents.md) |
| Claude in Slack | [Claude Tag](claude-tag.md) |
| People in your Claude Team or Enterprise organization, auto-connected to your MCP server (Claude chat, Claude Code, Cowork) | [Claude's Enterprise Managed Auth](claude-ema.md) |
| Defakto, or your own agent platform | [Self-hosted or Defakto issuer](self-hosted-issuer.md) |
| An agent or app acting for a signed-in person (Okta, Entra ID, Keycloak as identity provider) | [ID-JAG with Okta, Entra or Keycloak](idjag-okta.md) |
| ...whose clients publish a metadata document instead of registering | [CIMD clients](cimd.md) |
| People signed in with Entra, through Entra's on-behalf-of flow | [People signed in with Entra (on-behalf-of)](entra-obo.md) |

Not sure which grant fits? See [Which grant do I need?](../choosing-a-grant.md).

## What should the agent end up with?

| Credential | Agents | People | Guide |
| --- | --- | --- | --- |
| The gateway's own JWT, for an MCP server or API | yes | yes | [MCP servers](mcp.md) |
| A token the Kubernetes API accepts | yes | not covered | [Kubernetes](kubernetes.md) |
| A Vault / OpenBao token | yes | yes | [Vault / OpenBao tokens](vault.md) |
| An SSH certificate | yes | yes | [SSH certificates](ssh.md) |
| Temporary AWS credentials | yes | yes | [AWS](aws.md) |
| A Google Cloud access token | yes | yes | [Google Cloud](gcp.md) |
| A Keycloak or Ory Hydra token | yes | yes (`jwt_bearer`) | [Keycloak and Ory Hydra](keycloak-hydra.md) |
| A Microsoft Entra token | yes (app-only) | no | [Entra for agents](entra-agents.md) |

## Policy and operations

- [External policy (AuthZEN / OPA)](../external-policy.md): let your own policy engine veto requests.
- [Running in production](production.md): TLS, Redis, several instances, key rotation, logs, upgrades.

## Testing with a stand-in issuer {#stand-in-issuer}

Real grants come from a platform, so a new set-up is easiest to test with a **stand-in**: the `wag` tool's mock
issuer, registered under the **same name** as the real one, on a staging gateway. The policies don't change, because
they refer to the registration by name.

```sh
wag mint -seed staging -print-jwks > /etc/wag-gateway/staging-issuer-jwks.json
```

```yaml
# fragment: on a staging gateway, replace the real issuer entry with this one (same name)
issuers:
  - name: acme
    issuer: https://wip.example.com/issuers/test     # wag mint's default -iss
    keys:
      jwks_file: /etc/wag-gateway/staging-issuer-jwks.json
```

Then mint grants with the claims your policies match on, and redeem them:

```sh
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ |
  wag redeem -resource https://mcp.example.com/mcp https://wag.example.com/token
```

For people, `wag mint-idjag` does the same as a mock identity provider (see
[ID-JAG with Okta](idjag-okta.md#test-it)). Anyone who knows a seed can sign with it: never leave a stand-in issuer in
a gateway that serves real agents. The [integration examples](../examples.md) run exactly this against real Vault,
OpenBao, Keycloak, Hydra, OpenSSH and Kubernetes, in CI.
