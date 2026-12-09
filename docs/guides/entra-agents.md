# Entra ID for agents (app-only)

Agents get a **Microsoft Entra ID access token** for an API that trusts Entra (Microsoft Graph, Azure Resource
Manager, your own app registrations). Entra can't accept a WAG itself: the gateway validates the grant and policy,
then gets an app-only token with its **own federated credential**, so there is no client secret anywhere. Reference:
[Entra ID backend](../backends/entra.md).

These modes are for agents only. For people signed in with Entra, the same backend type has `mode: on_behalf_of`,
which exchanges the person's own Entra access token; an ID-JAG can't be used for that. See
[People signed in with Entra](entra-obo.md).

!!! note "What has been tested"
    Entra must fetch the gateway's discovery document from a public `https` issuer, so there is no runnable example:
    the backend's tests run against a fake token endpoint, and
    [examples/entra](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/entra) is configuration only
    (checked in CI with `wag-gateway check`). Agent ID mode follows a preview product and is experimental.

## Configuration

```yaml
issuer: https://wag.example.com            # Entra must reach https://wag.example.com/.well-known/openid-configuration
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem   # a stable key: Entra trusts it through the issuer's JWKS

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}

backends:
  - name: default
    type: jwt
  - name: entra
    type: entra
    config:
      tenant_id: 00000000-0000-0000-0000-000000000000
      client_id: 11111111-1111-1111-1111-111111111111      # the app registration
      mode: app
      credential:
        source: self                       # the gateway signs its own client assertion
        # subject defaults to urn:wag-gateway:backend:entra

policies:
  - name: graph-readers
    issuer: acme
    match: {workspace: [wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ]}
    resources: [https://graph.microsoft.com]
    backend: entra
    # params: {entra_scope: "https://graph.microsoft.com/.default"}   # the default: <resource>/.default
```

Every agent the policy admits gets a token for the **same** app registration: Entra sees one identity, and per-agent
attribution exists only in the gateway's log. For one Entra identity per agent, see Agent ID mode in the
[reference](../backends/entra.md#agent-id-mode-experimental).

## Set up Entra

1. Serve the gateway at a public `https` issuer with a stable `signing.key_file`.
2. In the app registration, add a **federated identity credential**: issuer `https://wag.example.com`, subject
   `urn:wag-gateway:backend:entra` (`urn:wag-gateway:backend:<backend name>`), audience `api://AzureADTokenExchange`:

    ```sh
    az ad app federated-credential create --id 11111111-1111-1111-1111-111111111111 --parameters '{
      "name": "wag-gateway", "issuer": "https://wag.example.com",
      "subject": "urn:wag-gateway:backend:entra", "audiences": ["api://AzureADTokenExchange"]}'
    ```

3. Grant the app the **application permissions** (app roles) the agents need, with admin consent. Entra's app roles,
   not the policy's `scopes`, decide what the token can do.

On Azure, `credential.source: managed_identity` or `file` (AKS workload identity) replace the self-signed assertion
with the platform's own.

## Test it

With a [stand-in issuer](index.md#stand-in-issuer) registered as `acme` on a staging gateway that Entra can reach:

```sh
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ |
  wag redeem -json -resource https://graph.microsoft.com https://wag.example.com/token > out.json
curl -s -H "Authorization: Bearer $(jq -r .body.access_token out.json)" \
  'https://graph.microsoft.com/v1.0/users?$top=1'
```

**Success:** `HTTP 200` with an Entra access token. Entra decides its lifetime (usually 60–90 minutes): the gateway
passes the real `expires_in` through, up to `max_downstream_token_ttl` (default 2h), and logs that it outlives the
policy. Tokens are cached per scope until two minutes before they expire, so admitted agents share them.

**Failure:**

| Answer | Cause |
| --- | --- |
| `invalid_grant`, "the downstream identity system refused this agent" | Entra answered 400/401/403: no federated credential matching issuer, subject and audience (`AADSTS70021` in the gateway's log), Entra can't fetch the gateway's keys, or (Agent ID mode) no mapping for this agent |
| `server_error` | an unexpected Entra answer, or a token outliving `max_downstream_token_ttl` |
| `temporarily_unavailable` (503) | Entra 5xx or 429 |
