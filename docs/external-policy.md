# External policy (AuthZEN / OPA)

wag-gateway's own policies (the `policies` section) decide which agent, or which person with which client, may get
what. You can also ask your own policy engine. After a gateway policy allows a request, the gateway asks an
external **policy decision point** (PDP), and issues the credential only if the PDP also says yes.

- **It only narrows.** The PDP is asked only about requests the gateway's own rules already allow. A "yes" from the
  PDP never grants anything those rules refuse.
- **It fails closed.** All of these are refusals: a "no", a timeout, a connection error, any HTTP status other than
  200, a body over 64 KiB, a body that isn't JSON, or a missing or non-boolean decision.
- **The grant is not spent** when the PDP refuses. The same grant can be presented again once the PDP allows it.
- Agents get `invalid_grant`. A person gets `access_denied`, with the same description as every other "this person
  may not" refusal.

Two protocols are supported:

| `type` | Protocol | Request |
| --- | --- | --- |
| `authzen` | OpenID AuthZEN Authorization API 1.0, Access Evaluation | `POST {url}/access/v1/evaluation` |
| `opa` | Open Policy Agent data API | `POST {url}` (a rule, e.g. `https://opa:8181/v1/data/wag/allow`) with `{"input": …}` |

## Configuration

```yaml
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

- **The PDP URL** is taken exactly as configured. Redirects are not followed, and query strings and userinfo are
  refused.
- **Requests carry an `X-Request-ID`.** The gateway logs it with the decision, as `external_policy`,
  `external_decision` (`allow`, `deny` or `error`) and `external_request_id`.
- **Decisions are not cached** unless you set `cache_ttl`. Even then, the cache is keyed on the whole request except
  its timestamp, it holds only "yes", and it expires within a minute. Revoking access in the PDP therefore takes
  effect within `cache_ttl`.
- **SSH certificates:** the PDP is asked when the access token for the SSH resource is issued, not again at each
  `/ssh/sign`.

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
               "properties": {"backend": "default", "policy": "triage"}},
  "context":  {"grant_type": "wag", "scopes": ["tickets:read"], "token_ttl": 300, "time": "2026-12-09T12:00:00Z"}
}
```

For a person (ID-JAG), the subject is the local user, with the identity provider and the client acting for them:

```json
"subject": {"type": "user", "id": "alice", "properties": {"identity_provider": "corp", "client_id": "desk-agent"}}
```

`context.grant_type` is `id-jag` for people. The request never contains the grant itself, a person's email address
or any credential.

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
	every s in input.context.scopes { s in {"tickets:read", "comments:write"} }
}

# People: Alice may use desk-agent for the docs MCP server, on weekdays.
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
external_policies:
  - name: opa
    type: opa
    url: https://opa.internal:8181/v1/data/wag/allow
```

The [OPA example](examples.md) runs the official OPA image next to the gateway and checks three cases: an allowed
agent, a refused one, and a refusal while OPA is down.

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
