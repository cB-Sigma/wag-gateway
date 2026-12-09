# ID-JAG with Okta, Entra or Keycloak

An agent or app acting **for a signed-in person** presents an Identity Assertion JWT Authorization Grant (ID-JAG):
your enterprise identity provider vouches that this client may act for this person at the gateway. This guide sets
the gateway up for one identity provider, one client and a few people, issuing the gateway's own token for an MCP
server. [People (ID-JAG)](id-jag.md) is the reference for every rule; [Which grant do I need?](../choosing-a-grant.md)
compares ID-JAG with the other options.

!!! note "What has been tested"
    ID-JAG is an OAuth working group draft (draft-ietf-oauth-identity-assertion-authz-grant-06). The gateway verifies
    ID-JAGs with oauth-wag's `go/idjag` and runs its shared test vectors. It has been exercised end to end with the
    mock identity provider (`wag mint-idjag`), including against real Vault, OpenBao, Keycloak and Hydra in the
    [examples](../examples.md), **not** against a live Okta, Entra ID or Keycloak acting as the identity provider.
    How each product issues ID-JAGs (and whether your edition does) is in its own documentation; the gateway's side
    below is the same for all of them.

## Configuration

```yaml
issuer: https://wag.example.com
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem

identity_providers:
  - name: corp
    issuer: https://acme.okta.com              # exactly the iss of its ID-JAGs (see the table below)
    keys:
      discovery: true
    clients: [desk-agent]                      # only this client may present corp's grants
    scopes: [docs:read, docs:write]            # scopes corp's grants may carry
    default_resource: https://docs.example.com/mcp

clients:
  - client_id: desk-agent                      # the client_id corp puts in the ID-JAG
    auth_method: client_secret_basic
    secret_file: /run/secrets/desk-agent       # openssl rand -hex 32 (at least 32 characters)

users:
  - name: alice                                # the local user: the token's sub
    links:
      - identity_provider: corp
        subject: 00u1a2b3c4d5e6f7              # alice's sub at corp
  - name: bob
    links:
      - identity_provider: corp
        subject: 00u7g8h9i0j1k2l3

policies:
  - name: people-docs
    identity_provider: corp                    # a policy for people
    match:
      users: [alice, bob]
      clients: [desk-agent]
    resources: [https://docs.example.com/mcp]
    scopes:
      allowed: [docs:read]
      default: [docs:read]
    token_ttl: 5m
```

The same gateway can also serve agents (WAGs): add `issuers` and policies with `issuer:` as in the other guides.

## Set up the identity provider

The identity provider must issue ID-JAGs (`typ: oauth-id-jag+jwt`) with:

- `iss` its issuer, `aud` **exactly** `https://wag.example.com` (the gateway's `issuer`);
- `client_id` the client acting for the person (here `desk-agent`), `sub` the person;
- optionally `resource` (`https://docs.example.com/mcp`) and `scope`;
- a lifetime of at most 5 minutes (`id_jag.max_assertion_lifetime`), and RS256 or ES256 signatures.

| Identity provider | `issuer` to configure | Notes |
| --- | --- | --- |
| Okta | `https://<org>.okta.com`, or a custom authorization server's `https://<org>.okta.com/oauth2/<id>` | Okta issues ID-JAGs through Cross App Access. Set it up as Okta's documentation describes, with the gateway's issuer `https://wag.example.com` as the audience. |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0` | One entry per tenant. If your ID-JAGs come from a shared multi-tenant issuer with a `tenant` claim, set `multi_tenant: true` and `tenant: <tenant id>`. For people whose Entra token should be exchanged with Entra's own on-behalf-of flow instead, see [Entra on-behalf-of](entra-obo.md). |
| Keycloak | `https://kc.example.com/realms/<realm>` | Only if your Keycloak issues ID-JAGs; Keycloak as a token *source* behind the gateway is a different set-up ([Keycloak and Ory Hydra](keycloak-hydra.md)). |

The client (`desk-agent`) gets an ID-JAG from the identity provider after the person signs in (for MCP, the
[Enterprise-Managed Authorization](https://modelcontextprotocol.io/) flow), then calls the gateway:

```http
POST /token
Authorization: Basic <desk-agent:secret, form-encoded>
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<ID-JAG>&resource=https://docs.example.com/mcp
```

**Linking people.** Each person must be linked in `users`, by their `sub` at the identity provider (Okta: the user
id, `00u...`; Entra: the `sub` claim, which is per application) or, with `trust_email: true` on the identity
provider, by email when the grant carries `email_verified: true`. Nobody is linked by default.

## Test it

On a staging gateway, replace `corp` with a mock identity provider of the same name (keys from `wag mint-idjag`), and
use a file for the key set instead of discovery:

```sh
wag mint-idjag -seed staging-idp -iss https://acme.okta.com -print-jwks > /etc/wag-gateway/staging-idp-jwks.json
```

```yaml
# fragment: staging only; replaces the real corp entry
identity_providers:
  - name: corp
    issuer: https://acme.okta.com
    keys: {jwks_file: /etc/wag-gateway/staging-idp-jwks.json}
    clients: [desk-agent]
    scopes: [docs:read, docs:write]
    default_resource: https://docs.example.com/mcp
```

Then sign an ID-JAG for alice and redeem it as `desk-agent` (the secret is read from the file and never printed):

```sh
wag mint-idjag -seed staging-idp -iss https://acme.okta.com -sub 00u1a2b3c4d5e6f7 -client-id desk-agent \
    -aud https://wag.example.com -resource https://docs.example.com/mcp -scope docs:read |
  wag redeem -client-id desk-agent -client-secret-file /run/secrets/desk-agent https://wag.example.com/token
```

**Success:**

```
HTTP 200
{
  "access_token": "eyJhbGciOiJFUzI1NiIsImtp... (722 bytes)",
  "expires_in": 300,
  "scope": "docs:read",
  "token_type": "Bearer"
}
```

The token's `sub` is `alice`, `client_id` and `act.sub` are `desk-agent`, and an `idjag` claim records the identity
provider, the person's subject there and the policy. The log line says
`"audit":"person alice via client desk-agent"`.

**Failure:**

| Try | Answer |
| --- | --- |
| `-sub 00u-unknown` (a person not in `users`) | `access_denied`: "this person may not obtain this token with this client" |
| `-client-id other` (a grant for another client) | `invalid_grant`: "the grant was issued to another client" |
| no `-client-id` / `-client-secret-file` on `wag redeem` | `invalid_client` (HTTP 401): "client authentication is required for this grant" |
| neither the grant nor the request names a resource, and no `default_resource` | `invalid_target`: "the resource parameter is required" |

Every "this person may not" refusal reads the same `access_denied`, whether the person is unlinked, filtered out, or
has no policy, so a client can't probe who is linked; the reason is in the gateway's log.

## Next

- Other credentials for people: [Vault](vault.md), [SSH](ssh.md), [AWS](aws.md), [Google Cloud](gcp.md),
  [Keycloak / Hydra](keycloak-hydra.md).
- Clients that publish a metadata document instead of registering: [CIMD clients](cimd.md).
- Clients with keys instead of secrets: `auth_method: private_key_jwt` ([People (ID-JAG)](id-jag.md#configuration)).
