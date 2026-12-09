# Microsoft Entra ID

Entra ID cannot accept a Workload Authorization Grant (WAG) itself. The `entra` backend gets an Entra token for the
resource using the gateway's own federated credential, so there is no client secret anywhere. For people signed in
with Entra, see [on-behalf-of mode](#on-behalf-of-mode-people-signed-in-with-entra).

## App mode (shared identity)

Every agent the policy admits receives a token for one Entra app registration (or managed identity). Entra sees one
identity; per-agent attribution exists only in the gateway's logs.

```yaml
# fragment: add to a complete configuration
backends:
  - name: entra
    type: entra
    config:
      tenant_id: 00000000-0000-0000-0000-000000000000
      client_id: 11111111-1111-1111-1111-111111111111      # the app registration
      mode: app
      credential:
        source: self          # self | managed_identity | file
        # subject: urn:wag-gateway:backend:entra   (default: urn:wag-gateway:backend:<name>)

policies:
  - name: graph-readers
    issuer: acme
    match: {workspace: [wrkspc_1]}
    resources: [https://graph.microsoft.com]
    backend: entra
    # params: {entra_scope: "https://graph.microsoft.com/.default"}   # default: <resource>/.default
```

Credential sources:

| `source` | The gateway's client assertion | Entra configuration |
| --- | --- | --- |
| `self` | a JWT the gateway signs: `iss` = gateway issuer, `sub` = `subject`, `aud` = `api://AzureADTokenExchange` | a federated identity credential on the app with that issuer, subject and audience; Entra must reach the gateway's `/.well-known/openid-configuration` |
| `managed_identity` | an IMDS token for `api://AzureADTokenExchange` (`managed_identity_client_id` for a user-assigned identity) | a federated credential on the app trusting the managed identity |
| `file` | the token in `token_file` (default `$AZURE_FEDERATED_TOKEN_FILE`, AKS workload identity) | the AKS federated credential |

Tokens are cached per scope until two minutes before expiry, so every admitted agent receives the same token for a
scope. Entra decides their lifetime (usually 60–90 minutes); the gateway passes the real `expires_in` through, up to
`max_downstream_token_ttl` (default 2h). Entra's app roles, not the policy's `scopes`, decide what the token can do;
the response reports the Entra scope requested.

No policy on the `jwt` backend may list `api://AzureADTokenExchange` as a resource: a gateway access token for that
audience could otherwise double as the gateway's own federated credential. The gateway refuses such a configuration.

## Agent ID mode (experimental)

With [Microsoft Entra Agent ID](https://learn.microsoft.com/entra/agent-id/), each agent can have its own agent
identity. Map WAG agents to agent identities explicitly; unmapped agents are refused.

```yaml
    # fragment: the config of an entra backend
    config:
      tenant_id: 00000000-0000-0000-0000-000000000000
      client_id: 22222222-2222-2222-2222-222222222222      # the agent identity blueprint
      mode: agent_id
      credential: {source: self}
      agents:
        - {registration: acme, agent_id: agent_011CYm1BLqPXpQRk5khsSXrs, agent_identity_id: 33333333-...}
        - {registration: acme, sub: "wimse://.../agent/agent_2", agent_identity_id: 44444444-...}
```

Flow per request:

1. The blueprint runs `client_credentials` with its client assertion, `scope=api://AzureADTokenExchange/.default`
   and `fmi_path=<agent identity id>`.
2. The agent identity runs `client_credentials` for the resource with that token as its client assertion.

This mode follows Microsoft's published flow for autonomous agents; Agent ID is in preview and may change.

## On-behalf-of mode (people signed in with Entra)

`mode: on_behalf_of` serves people, never agents. A client exchanges a signed-in person's Entra access token for the
gateway's application at the token endpoint; the gateway checks it and exchanges it with Entra's on-behalf-of flow
for a token for the one scope the policy fixes (`params.entra_scope`). The gateway authenticates with the same
credential sources as above (no client secret), never asks for `offline_access`, caches results per presented
token, person, client and target, and relays Conditional Access claims challenges to the client.

```yaml
    config:
      mode: on_behalf_of
      tenant_id: 11111111-2222-3333-4444-555555555555   # an entra_people entry's tenant
      client_id: aaaaaaaa-0000-0000-0000-000000000001   # that entry's app_id
      credential: {source: self}
      # obo_cache_size: 10000
      # app_id_uris: [https://gateway.contoso.example]  # custom identifier URIs of the app, refused in entra_scope
```

See [People signed in with Entra (on-behalf-of)](../guides/entra-obo.md) for the validation rules, the Entra-side
setup (v2.0 tokens, consent), claims challenges and the caveats: the returned token is a bearer token, and Microsoft
discourages relaying a middle tier's tokens to clients.
