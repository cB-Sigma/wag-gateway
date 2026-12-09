# Self-hosted or Defakto issuer

wag-gateway accepts Workload Authorization Grants (WAGs) from any issuer you register, not only Claude: agentic
identity providers such as Defakto, which supports WAG today
([source](https://claude.com/resources/articles/workload-authorization-grant)), or an agent platform you run yourself.
Whether an issuer attests the workload before it signs is that issuer's choice; WAG doesn't require it.

This guide covers what such an issuer must produce and how to register it. Defakto's own set-up (where its issuer URL
and keys are published, which claims it sets) is in Defakto's documentation; this page doesn't describe it, and
wag-gateway's CI has not run against Defakto.

## What the issuer must produce

A compact JWS, at most 16 KiB, that the gateway checks in this order ([security model](../security.md)):

| Part | Requirement |
| --- | --- |
| header `typ` | `oauth-wag+jwt` |
| header `alg` | one of the registration's `algorithms` (default `ES256`; also ES384, ES512, EdDSA, RS256, PS256); never `none` or HMAC; no `crit`, `jku`, `jwk`, `x5u`, `x5c` |
| header `kid` | a key in the issuer's published JWK Set (may be omitted only if exactly one key fits the algorithm) |
| `iss` | exactly the registered issuer URL (`https`) |
| `sub` | the agent, unique within the issuer (at most 1024 bytes); `wimse://` URIs work well |
| `aud` | the gateway's `issuer`: a string or a one-element array |
| `iat`, `exp`, `nbf` | `exp - iat` at most the registration's `max_assertion_lifetime` (default 60 s); `nbf` optional |
| `jti` | unique per grant (at most 256 bytes); each is accepted once |
| `cnf` | absent (proof of possession isn't specified yet) |
| anything else | optional claims policies can match: `workspace`, `agent_id`, `tenant`, `aud_tenant`, `scope`, or any string or array-of-strings claim |

Keys: publish an OpenID or RFC 8414 discovery document whose `issuer` equals the `iss` byte for byte and whose
`jwks_uri` serves the JWK Set over `https`, or give the gateway a JWK Set URL or file directly.

`wag decode` shows every rule a grant breaks, without needing keys; run it on your issuer's output:

```sh
wag decode -aud https://wag.example.com grant.jwt
wag verify -aud https://wag.example.com -issuer https://agents.example.org grant.jwt   # with the real keys
```

## Configuration

```yaml
issuer: https://wag.example.com
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem

issuers:
  - name: platform
    issuer: https://agents.example.org          # your issuer, exactly as in iss
    keys:
      jwks_uri: https://agents.example.org/.well-known/jwks.json   # or discovery: true
      refresh_interval: 15m
      max_stale: 1h                             # old keys work this long while the issuer is unreachable
    algorithms: [ES256, EdDSA]
    max_assertion_lifetime: 2m                  # your grants' exp - iat, at most 1h

policies:
  - name: build-agents
    issuer: platform
    match:
      sub_prefix: [spiffe://example.org/agents/build/]   # any claim scheme your issuer uses
      claims:
        environment: [prod]
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [repo:read]
      default: [repo:read]
    token_ttl: 5m
```

### One issuer, many tenants

If one issuer signs for several organizations, register it once per organization with a **tenant pin** (the same
claim name, distinct values), so a grant matches exactly one registration:

```yaml
# fragment: two registrations of one shared issuer
issuers:
  - name: tenant-a
    issuer: https://agents.example.org
    keys: {discovery: true}
    tenant: {claim: org, value: org-a}
  - name: tenant-b
    issuer: https://agents.example.org
    keys: {discovery: true}
    tenant: {claim: org, value: org-b}
```

A registration without a pin on a shared issuer, or two pins on different claims, is a configuration error.

## Test it

Before your issuer is ready, a [stand-in issuer](index.md#stand-in-issuer) registered as `platform` signs grants of
the same shape:

```sh
wag mint -seed staging -aud https://wag.example.com \
    -sub spiffe://example.org/agents/build/builder-7 -claim environment=prod |
  wag redeem -resource https://mcp.example.com/mcp https://wag.example.com/token
```

Then with the real issuer: get one of its grants and redeem it the same way (`wag redeem ... < grant.jwt`).

**Success:** `HTTP 200` and an access token whose `sub` is `platform:spiffe://example.org/agents/build/builder-7`.

**Failure:**

| Error description | Cause |
| --- | --- |
| "the assertion's issuer is not a trusted workload identity provider" | `iss` differs from the registration (trailing slash, http vs https) |
| "assertion kid is not a current signing key of the issuer" | the key isn't in the JWK Set the gateway fetched (rotation: the gateway refetches at most every `min_refetch_interval`) |
| "the issuer's keys could not be obtained; retry later" (503) | the JWK Set or discovery document isn't reachable, or discovery's `issuer` doesn't match |
| "assertion lifetime exp-iat exceeds 2m0s" | raise `max_assertion_lifetime`, or issue shorter grants |
| "no policy allows this agent" | the claims don't match any policy |

All refusals: [Troubleshooting](../reference/troubleshooting.md).
