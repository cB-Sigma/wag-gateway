# Claude Tag

Claude Tag (Claude in Slack) can exchange its identity token at an authorization server you run
([Connect an authorization server](https://claude.com/docs/claude-tag/admins/federated-access/authorization-server)).
Its token is based on the Workload Authorization Grant draft but differs from Managed Agents' grants:

| | Claude Managed Agents | Claude Tag |
| --- | --- | --- |
| Issuer | one per customer | shared: `https://identity.anthropic.com/agents` |
| Lifetime | 45 s | 10 minutes |
| `typ` | `oauth-wag+jwt` | not documented |
| `resource` | always sent | only if you configure one |
| Organization | the issuer | the `tenant` claim and the `sub` prefix |

wag-gateway supports Tag through an explicit compatibility profile, off by default.

## Configure

```yaml
issuer: https://wag.example.com            # enter this in Tag's Issuer URL field
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem

issuers:
  - name: tag-acme
    profile: claude-tag      # issuer https://identity.anthropic.com/agents and its documented jwks.json by default
    tenant:
      claim: tenant
      value: org_01Hx7rQkPzT9sN3mVbJw2eYd    # your organization id ("Tenant ID for tokens" in the console)
    default_resource: https://api.example.com  # used when Tag sends no resource

policies:
  - name: tag-ops-channel
    issuer: tag-acme
    match:
      agent_id: [cagt_01Mz4kVnXr8TqWb2pLsJ7hYe]   # one Slack channel's agent
    resources: [https://api.example.com]
    token_ttl: 10m           # Tag caches tokens that live 5 minutes to 1 day
```

What the profile changes, and only for this registration:

- The tenant pin is **mandatory** and must be the `tenant` claim. Every organization's tokens come from the same
  issuer, so a pin on anything else (for example `platform`) would admit other organizations.
- `sub` must be exactly `wimse://identity.anthropic.com/org/<tenant>/agent/<id>` (refused as `agent_not_allowed`).
- `typ` may be `oauth-wag+jwt`, `JWT` or absent.
- The lifetime bound defaults to 600 s (Tag tokens live exactly 10 minutes); clock skew applies to `exp` as usual.

## Console values

In the Claude Tag console, use your gateway's token endpoint (`https://wag.example.com/token`) and enter the gateway's
`issuer` in the **Issuer URL** field. If you leave Issuer URL empty, Tag uses the token endpoint as the audience; then
set `accept_token_endpoint_audience: true`.

Tag caches a token when `expires_in` is between 5 minutes and 1 day, so give Tag policies a `token_ttl` of at least
`5m`. Tag reads only the `error` code and honours `Retry-After` on 429 and 503, which the gateway sends on every 503.

## Agent ids change

Agent ids identify Claude in one Slack channel and change when a channel is recreated. Policies by `agent_id` need
updating then; the gateway logs every refusal with the agent's `sub`, so you can see the new id.

## Test it

Claude Tag's tokens have no `typ` header, a 10-minute lifetime and a `sub` under your organization. A
[stand-in issuer](index.md#stand-in-issuer) on a staging gateway can sign the same shape. Register it with the profile
and the tenant pin:

```yaml
# fragment: staging only; replaces the real tag-acme entry
issuers:
  - name: tag-acme
    profile: claude-tag
    issuer: https://wip.example.com/issuers/test
    keys: {jwks_file: /etc/wag-gateway/staging-issuer-jwks.json}
    tenant: {claim: tenant, value: org_01Hx7rQkPzT9sN3mVbJw2eYd}
    default_resource: https://api.example.com
```

```sh
wag mint -seed staging -aud https://wag.example.com -typ "" -lifetime 10m \
    -sub wimse://wip.example.com/org/org_01Hx7rQkPzT9sN3mVbJw2eYd/agent/cagt_01Mz4kVnXr8TqWb2pLsJ7hYe \
    -claim tenant=org_01Hx7rQkPzT9sN3mVbJw2eYd -claim agent_id=cagt_01Mz4kVnXr8TqWb2pLsJ7hYe |
  wag redeem https://wag.example.com/token
```

The profile expects `sub` to be `wimse://<issuer host>/org/<tenant>/agent/<id>`, so the stand-in's subjects use its
own host, `wip.example.com`; real Tag tokens use `identity.anthropic.com`.

**Success:** `HTTP 200`, `expires_in: 600`, for `https://api.example.com` (the `default_resource`, since no
`resource` was sent). **Failure:** a `sub` outside your organization's prefix gets `invalid_grant` ("sub does not belong
to the pinned organization"); another organization's tenant gets `invalid_grant` ("the assertion's tenant is not
registered for this issuer"); an agent id the policy doesn't list gets `invalid_grant` ("no policy allows this agent").
