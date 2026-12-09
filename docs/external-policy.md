# External policy (AuthZEN / OPA)

wag-gateway's own policies (the `policies` section) decide which agent, or which person with which client, may get
what. You can also ask your own policy engine. After a gateway policy allows a request, the gateway asks an
external **policy decision point** (PDP), and issues the credential only if the PDP also says yes.

- **It only narrows.** The PDP is asked only about requests the gateway's own rules already allow. A "yes" from the
  PDP never grants anything those rules refuse.
- **It fails closed.** All of these are refusals: a "no", a timeout, a connection error, any HTTP status other than
  200, a body over 64 KiB, a body that isn't JSON, or a missing or non-boolean decision.
- **The grant is not spent** when the PDP refuses. The same grant can be presented again once the PDP allows it.
- Agents get `invalid_grant` when the PDP says no or gives an answer the gateway can't use (a 4xx, an undefined OPA
  rule, a malformed decision). They get `temporarily_unavailable` (HTTP 503, with `Retry-After`) when the PDP can't
  be reached, times out or fails with a 5xx or 429, since the grant is still good. A person gets `access_denied` either
  way, with the same description as every other "this person may not" refusal.
- With OPA, give the rule a default (`default allow := false`), so a "no" is an answer rather than an undefined rule.

Two protocols are supported:

| `type` | Protocol | Request |
| --- | --- | --- |
| `authzen` | OpenID AuthZEN Authorization API 1.0, Access Evaluation | `POST {url}/access/v1/evaluation` |
| `opa` | Open Policy Agent data API | `POST {url}` (a rule, e.g. `https://opa:8181/v1/data/wag/allow`) with `{"input": …}` |

## Configuration

```yaml
issuer: https://wag.example.com
listen: ":8080"
signing:
  key_file: /run/secrets/wag-signing-key.pem
issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}

external_policies:
  - name: pdp
    type: authzen                     # or opa
    url: https://pdp.example.com      # https (http only with insecure_dev)
    timeout: 2s                       # default 2s, at most 10s
    bearer_token_file: /run/secrets/pdp-token   # optional: Authorization: Bearer
    ca_file: /etc/ssl/pdp-ca.pem      # optional: trust for the PDP's certificate
    cert_file: /etc/ssl/gw.pem        # optional: mTLS client certificate...
    key_file: /etc/ssl/gw-key.pem     # ...and key
    cache_ttl: 0s                     # optional: cache "yes" for identical requests, at most 1m; "no" is never cached

external_policy: pdp                  # every policy asks pdp...

policies:
  - name: triage
    issuer: acme
    match: {workspace: [wrkspc_1]}
    resources: [https://mcp.example.com/mcp]
    # external_policy: other-pdp      # ...unless it names another one
    # external_policy: none           # ...or none
```

- **The PDP URL** is taken exactly as configured. Redirects are not followed, and query strings, fragments,
  userinfo, non-canonical encodings (such as `%2F`), `//` and `.`/`..` segments in the path are refused. The standard `HTTPS_PROXY` /
  `NO_PROXY` variables apply, as for the gateway's other outbound
  calls; TLS still runs end to end with the PDP through a proxy. (With an `http://` URL under `insecure_dev`, a
  proxy would see the request and the bearer token.)
- **Requests carry an `X-Request-ID`.** The gateway logs it with the decision, as `external_policy`,
  `external_decision` (`allow`, `deny` or `error`) and `external_request_id`.
- **Decisions are not cached** unless you set `cache_ttl`. Even then, the cache is keyed on the whole request except
  its timestamp (so a "yes" for one set of scopes, params or principals is never reused for another), it holds only
  "yes", and it expires within a minute. Revoking access in the PDP therefore takes
  effect within `cache_ttl`, and a time-based rule (like the weekday rule below) may still say yes for up to
  `cache_ttl` after its boundary. `context.time` is in UTC.
- **SSH certificates:** the PDP is asked twice. When the access token for the SSH resource is issued, the request
  carries `resource.properties.ssh_principals` (every principal `/ssh/sign` may sign for: the policy's
  `ssh_principals`, or the person's `users[].ssh_principals`) and `ssh_ttl` (the certificate lifetime in seconds).
  Then at each `/ssh/sign`, with `action.name` `sign_ssh_certificate`, the same subject, `grant_type` and
  `resource.properties.backend` (the policy's backend; the CA is `params.ssh_backend`), and the exact principals and
  lifetime of the certificate about to be signed. A "no" there is `403 access_denied`; a PDP that can't be reached
  is `503`. With `cache_ttl`, an identical `/ssh/sign` request (same principals and lifetime) reuses a cached "yes".
  The lifetime is the policy's `ssh_ttl`, shortened only when the access token has less time left.
- **Load:** the gateway waits on at most `max_concurrent` requests (default 64) to one PDP at a time. A request that gets no slot
  within `timeout` is refused like an unreachable PDP. With `cache_ttl`, identical requests in flight share one
  answer. A call is cancelled as soon as no request is waiting for it, so clients that hang up don't keep the PDP
  busy.
- **No way around it:** every way to obtain a credential under a policy with an external policy asks it: the token
  endpoint for agents, ID-JAG and the Entra token exchange, and `/ssh/sign`. A
  PDP that can't be reached refuses (`503` for agents, the usual `access_denied` for people); nothing falls back to
  issuing without it. A misconfigured `external_policies` entry, or an `external_policy` naming one that doesn't
  exist, stops the gateway from starting, and so does an `external_policies` entry that no policy uses (a forgotten
  `external_policy`). Only `external_policy: none` turns the check off for a policy.
- **What the PDP sees:** it is asked after the gateway's rules allow the request and before the grant is spent, so
  it may also be asked about a grant that then turns out to be already used (and is refused). The PDP's own log
  can therefore show a "yes" for a request the gateway refused; the gateway's log is the record of what was issued.
- **Timing:** a person who is linked and allowed by the gateway's rules takes one PDP round trip longer to refuse
  than one who is not. Clients that hold ID-JAGs could notice. Keep the PDP fast and the `timeout` short.

## The request

Both types send the same object. AuthZEN receives it as the request body; OPA receives it as `input`. It is an
AuthZEN access evaluation:

```json
{
  "subject":  {"type": "agent", "id": "acme:wimse://…/agent/agent_1",
               "properties": {"issuer": "https://…", "registration": "acme", "tenant": "iss_acme",
                              "workspace": "wrkspc_1", "agent_id": "agent_1"}},
  "action":   {"name": "issue_credential"},
  "resource": {"type": "resource", "id": "https://mcp.example.com/mcp",
               "properties": {"backend": "default", "policy": "triage", "params": {}}},
  "context":  {"grant_type": "wag", "scopes": ["tickets:read"], "token_ttl": 300, "time": "2026-12-09T12:00:00Z"}
}
```

For a person (ID-JAG), the subject is the local user, with the identity provider and the client acting for them:

```json
"subject": {"type": "user", "id": "alice",
            "properties": {"identity_provider": "corp", "client_id": "desk-agent",
                           "idp_issuer": "https://corp.okta.com", "idp_subject": "00u1abc", "linked_by": "subject"}}
```

`idp_issuer` and `idp_subject` are the person's identity at the identity provider: its `iss` and `sub`, as the
provider sends them, with `tenant` when the provider has tenants (always, for Entra: the tenant id) (a provider that uses email addresses as `sub` puts one here). `linked_by` says how that
identity was linked to the local user: `subject` (a `users[].links` subject) or `email` (a verified email address;
the address itself is never sent). For the Entra token exchange, `idp_subject` is the user's object id, repeated as
`entra_oid`, and `entra_azp` is the application the person signed in to. `entra_azp` is sent only when the token is
issued, not at `/ssh/sign`.

`context.grant_type` is `id-jag` for people (`entra-obo` for the Entra token exchange). The request never contains
the grant itself or any credential, and the gateway never adds a person's email address to it.

What is asked is what will be issued:

- **`resource.id`** is the resource exactly as the token names it (its `aud`). The gateway matches resources
  byte for byte against the policy, so another spelling of the same URL (case, a trailing `/`, `:443`,
  percent-encoding) is refused before the PDP is asked. Compare `resource.id` with the strings in your policy.
- **`context.scopes`** are the scopes the gateway's policy grants: the request's scopes after the policy's checks,
  or the policy's `default` when none were asked for. Some backends ask their downstream system for scopes of their
  own: Entra (`entra_scope`, or `<resource>/.default`), Keycloak or Hydra (`upstream_scope`, or the backend's
  `scope`), Google Cloud (`gcp_scopes`, or the backend's `scopes`). Those are in `params` or the backend's
  configuration, and the downstream system has the last word on what its token holds. Write PDP rules about them
  with `params` and `backend`, not `context.scopes`.
- **`context.token_ttl`** is the policy's lifetime in seconds. **`context.max_token_ttl`** is the longest the
  credential may live: the same, except for backends whose downstream system sets the lifetime (Entra, and
  `upstream` with `accept_downstream_lifetime`), where it is `max_downstream_token_ttl`.
- **`resource.properties.params`** are the policy's `params`: the Vault role or policies, AWS role, Google service
  account, Entra or upstream scope the credential is issued with. For a policy's SSH resource,
  `ssh_principals` and `ssh_ttl` are added (see above).

## The answer

- **AuthZEN:** `{"decision": true}` allows, and `{"decision": false}` refuses. The response `context` (reasons,
  advice) is ignored; it is never used to widen anything.
- **OPA:** `{"result": true}` or `{"result": {"allow": true, …}}` allows. Anything else refuses, including `false` and a
  missing `result`, which is what OPA returns when the rule is undefined. Give the rule a `default`.

The answer is yes or no. There is no standard way yet for a PDP to narrow the scopes of a request: AuthZEN 1.0
leaves the response `context` to implementations, and the working group's OAuth token issuance profile, one evaluation
per scope, is still a draft. To limit scopes, refuse requests whose `context.scopes` you don't allow, or narrow the
scopes in the gateway policy.

## Open Policy Agent

```rego
package wag

default allow := false

allow if {
	input.action.name == "issue_credential"
	input.subject.type == "agent"
	input.subject.properties.workspace == "wrkspc_1"
	input.resource.id == "https://mcp.example.com/mcp"
	count(input.context.scopes) > 0
	every s in input.context.scopes { s in {"tickets:read", "comments:write"} }
}

# People: Alice may use desk-agent for the docs MCP server, on weekdays (UTC).
allow if {
	input.subject.type == "user"
	input.subject.id == "alice"
	input.subject.properties.client_id == "desk-agent"
	input.resource.id == "https://docs.example.com/mcp"
	time.weekday(time.parse_rfc3339_ns(input.context.time)) != "Saturday"
	time.weekday(time.parse_rfc3339_ns(input.context.time)) != "Sunday"
}
```

```yaml
# fragment: add to a complete configuration
external_policies:
  - name: opa
    type: opa
    url: https://opa.internal:8181/v1/data/wag/allow
```

### Test it

With a [stand-in issuer](guides/index.md#stand-in-issuer) registered as `acme` on a staging gateway, and the rule
above loaded in OPA (`opa run --server --addr :8181 wag.rego`):

```sh
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_1 |
  wag redeem -resource https://mcp.example.com/mcp https://wag.example.com/token     # HTTP 200
```

Change the rule's workspace and try again: a grant the gateway's own policy allows but OPA doesn't gets `invalid_grant`, "the external policy does not allow this
request", and the log line has `"external_decision":"deny"`. With OPA stopped, the same request gets HTTP 503
`temporarily_unavailable`, "the external policy could not be reached; retry later", and the grant stays unspent.

The [OPA example](examples.md) runs the official OPA image next to the gateway and checks three cases in CI: an
allowed agent, a refused one, and a refusal while OPA is down.

## AuthZEN PDPs (Cedar, Cerbos and others)

Any PDP that implements the AuthZEN Access Evaluation API works with `type: authzen`. The gateway sends the request
above to `{url}/access/v1/evaluation`. Write the PDP's policy in its own language against `subject.type`
(`agent` or `user`), `subject.id`, `subject.properties`, `resource.id` and `context`. A Cedar-style policy might read:

```cedar
permit (
  principal is Agent,
  action == Action::"issue_credential",
  resource == Resource::"https://mcp.example.com/mcp"
) when { principal.workspace == "wrkspc_1" };
```

How the AuthZEN request maps onto entities is specific to each PDP and its AuthZEN adapter. Check your PDP's
documentation. wag-gateway has been tested against the protocol, not against each product.

## Status of AuthZEN

The OpenID Foundation approved the **AuthZEN Authorization API 1.0** as a Final Specification on 11 January 2026
(<https://openid.net/specs/authorization-api-1_0.html>). The AuthZEN working group has held interoperability events
since 2024 (<https://authzen-interop.net>). Implementations taking part include:

- Aserto/Topaz, Axiomatics, Cerbos, PlainID, Rock Solid Knowledge, SGNL, Hexa, Ping, OpenFGA and WSO2;
- Amazon Verified Permissions (Cedar);
- OPA, through an AuthZEN proxy.

Those results are interop test runs, not certification, and AuthZEN has no certification programme yet. OPA's own API
is not AuthZEN, which is why `type: opa` exists.
