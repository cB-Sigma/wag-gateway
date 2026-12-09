# Kubernetes

A Kubernetes API server can trust wag-gateway directly. The gateway's ordinary access tokens (the default `jwt`
backend) are JWTs, and Kubernetes' [structured authentication
configuration](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#using-authentication-configuration)
accepts JWTs from any issuer you configure. No new backend is needed: an agent asks the gateway for a token whose
audience is the cluster, and presents it to the API server as a bearer token. RBAC does the rest.

Structured authentication is stable since Kubernetes 1.34 (`apiserver.config.k8s.io/v1`; earlier releases from 1.30
have `v1beta1`). It can't be combined with the legacy `--oidc-*` flags.

## Gateway

```yaml
issuer: https://wag.example.com      # https, reachable by the API server (or give it certificateAuthority)
signing:
  key_file: /run/secrets/wag-signing-key.pem   # ES256

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}

policies:
  - name: cluster-readers
    issuer: acme
    match: {workspace: [wrkspc_ops]}
    resources: [https://kubernetes.example.com]  # = the API server's audience
    backend: default
    token_ttl: 5m
```

## API server

`--authentication-config=/etc/kubernetes/wag/authentication-config.yaml`:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://wag.example.com
      audiences: [https://kubernetes.example.com]
      # certificateAuthority: |   # PEM, if the gateway's certificate isn't publicly trusted
    claimValidationRules:
      - expression: "claims.wag.registration == 'acme'"
        message: only agents of the acme registration
    claimMappings:
      username:
        expression: "'wag:' + claims.sub"              # wag:acme:wimse://.../agent/agent_1
      groups:
        expression: "(has(claims.wag.workspace) ? ['wag:workspace:' + claims.wag.registration + ':' + claims.wag.workspace] : []) + ['wag:policy:' + claims.wag.policy]"
      uid:
        expression: "claims.sub"
      extra:
        - key: wag-gateway.example/agent-id
          valueExpression: "has(claims.wag.agent_id) ? claims.wag.agent_id : ''"
    userValidationRules:
      - expression: "!user.username.startsWith('system:')"
        message: agents cannot take system identities
```

The gateway's access token carries `sub` (`<registration>:<agent sub>` with the jwt backend's default
`subject: prefixed`; with `subject: original`, agents of different registrations can share a username, so keep the
prefix) and a `wag` object with `registration`,
`policy`, `workspace`, `agent_id`, `iss`, `sub` and the tenant. CEL expressions reach them as `claims.wag.workspace`
and so on. Prefix every mapped name (`wag:` here) so that agents can't collide with your other users and groups.

## RBAC

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ops-agents-view
  namespace: ops
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: wag:workspace:acme:wrkspc_ops          # every agent of the workspace
  # - kind: User                            # or one agent
  #   name: wag:acme:wimse://identity.anthropic.com/issuers/iss_abc/agent/agent_1
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
```

## The agent

```sh
# a stand-in grant on a staging gateway (see Guides: testing with a stand-in issuer):
#   wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_ops

TOKEN=$(get-grant | wag redeem -json -resource https://kubernetes.example.com https://wag.example.com/token | jq -r .body.access_token)
kubectl --token "$TOKEN" auth whoami
```

`get-grant` stands for however the agent's platform hands it a fresh grant; to test before a platform is connected,
use a [stand-in issuer](index.md#stand-in-issuer). The token lives `token_ttl` (5 minutes here), and the API server
checks its signature, issuer, audience and expiry on every request.

**Success:** `kubectl auth whoami` shows `Username: wag:acme:<agent sub>` and the groups `wag:workspace:acme:wrkspc_ops`
and `wag:policy:cluster-readers`; RBAC decides from there. **Failure:** `error: You must be logged in to the server
(Unauthorized)` means the API server rejected the token (issuer, audience, an unreachable JWKS or a failed
`claimValidationRules`); the API server's log says which. `Forbidden` means it authenticated the agent and RBAC
refused.

## Try it

[examples/kubernetes](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/kubernetes) runs a real
`kube-apiserver` 1.34 with etcd next to the gateway (no nodes: authentication and RBAC are the API server's job).
Its `run.sh` checks that:

- `kubectl auth whoami` shows the agent's mapped user and group;
- RBAC lets the agent read one ConfigMap and forbids secrets;
- a gateway token issued for another audience is unauthorized.
