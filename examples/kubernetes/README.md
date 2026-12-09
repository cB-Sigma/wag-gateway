# Kubernetes

A real Kubernetes API server (`kube-apiserver` 1.34 with etcd) trusts wag-gateway as a JWT issuer through its
[structured authentication configuration](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#using-authentication-configuration).
An agent asks the gateway for an ordinary access token whose audience is the cluster and uses it with `kubectl`.
RBAC decides the rest. No new backend: the default `jwt` backend's tokens are the credential.

```
agent ──grant──▶ wag-gateway ──access token (iss = https://wag-gateway:8443, aud = the cluster)──▶ agent ──▶ kube-apiserver
```

The API server maps the token's claims:
- the user is `wag:` + `sub`;
- the groups are `wag:workspace:<registration>:<workspace>`;
- the extra attributes carry the policy;
- a validation rule admits only the `demo` registration.

[`rbac.yaml`](rbac.yaml) lets the workspace's agents read ConfigMaps in one namespace.

There are no nodes or kubelet: authentication and RBAC are the API server's job, so the example runs anywhere
Docker runs. The API server only trusts `https` issuers, so `setup.sh` creates a throwaway CA and certificates.

## Run

Needs `openssl` and `kubectl`.

```sh
../common/setup.sh            # once
./setup.sh                    # TLS files, admin token, authentication config (tls/, auth/)
docker compose up -d
./run.sh
./teardown.sh                 # stops the stack, deletes tls/ and auth/
```

`run.sh` checks:
1. `kubectl auth whoami` with the agent's token shows `wag:demo:wimse://…/agent/agent_011demo` in group `wag:workspace:demo:wrkspc_demo`.
2. The agent can read the `agent-settings` ConfigMap in namespace `agents`.
3. Listing secrets in `kube-system` is Forbidden.
4. A gateway token issued for a different audience is Unauthorized.

`./kubectl.sh` wraps `kubectl` for this API server: `./kubectl.sh --admin …` as the example's admin, or
`./kubectl.sh --token "$(cat token.txt)" …` as the agent.

The gateway generates a new key at every start. After restarting only the gateway, give the API server a minute to
refetch its keys, or restart the whole stack.

See [docs/guides/kubernetes.md](../../docs/guides/kubernetes.md).
