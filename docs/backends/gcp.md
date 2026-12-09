# Google Cloud

The `gcp` backend gives an admitted agent a **Google Cloud access token** through
[Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation). A workload identity
pool has an OIDC provider that trusts the gateway's issuer. For each request the gateway:

1. signs a short JWT for the agent;
2. exchanges it at Google's Security Token Service (`sts.googleapis.com`) for a federated token;
3. either impersonates a service account with IAM Credentials `generateAccessToken`, or returns the federated token
   itself.

**No Google credential is stored.** The STS call is unauthenticated, and impersonation uses the federated token.

```yaml
signing:
  key_file: /run/secrets/wag-signing-key.pem   # ES256: Google accepts RS256 and ES256, not EdDSA

backends:
  - name: gcp
    type: gcp
    config:
      workload_identity_provider: projects/123456789012/locations/global/workloadIdentityPools/agents/providers/wag-gateway
      service_account: agents-reader@my-project.iam.gserviceaccount.com   # default; params can override
      # scopes: [https://www.googleapis.com/auth/cloud-platform]          # default
      # audience: ...          # default https://iam.googleapis.com/<workload_identity_provider>
      # allow_lifetime_extension: false   # token_ttl above 1h; needs Google's org policy
      # google_subject_claim: sub         # or wag_subject_hash, for subjects over 127 bytes

  - name: gcp-direct
    type: gcp
    config:
      workload_identity_provider: projects/123456789012/locations/global/workloadIdentityPools/agents-direct/providers/wag-gateway   # its own pool
      return_federated_token: true        # no impersonation: see below

policies:
  - name: bucket-readers
    issuer: acme
    match: {workspace: [wrkspc_data]}
    resources: [https://gcp.example.com/bucket-readers]
    backend: gcp
    token_ttl: 10m                        # = generateAccessToken lifetime
    params:
      gcp_service_account: bucket-reader@my-project.iam.gserviceaccount.com
      gcp_scopes: https://www.googleapis.com/auth/devstorage.read_only
```

The response is a normal bearer token response, plus `gcp_service_account` (when impersonating) and `gcp_scopes` (the
Google OAuth scopes requested). The `scope` member stays reserved for the policy's own scopes, which Google doesn't
know about.

When impersonating, the gateway exchanges its JWT for a `cloud-platform` federated token, which
`generateAccessToken` requires. The scopes in `gcp_scopes` go to the service account's token. A federated token
(`return_federated_token`) is always `cloud-platform`; IAM bindings, not scopes, limit it, and `gcp_scopes` is refused
on such a backend.

## The JWT

| Claim | Value |
| --- | --- |
| `iss` | the gateway's issuer |
| `sub` | `<registration>:<agent sub>` |
| `aud` | `https://iam.googleapis.com/<provider resource name>`: the provider's default allowed audience |
| `exp` | 5 minutes when impersonating. With `return_federated_token`, the policy's `token_ttl` (at most 1h), because Google gives the federated token the JWT's expiry. |
| `wag_subject_hash` | 32 hex characters: a hash of `sub`, for subjects too long for `google.subject` |
| `wag_*` | `wag_registration`, `wag_policy`, `wag_workspace`, `wag_agent_id`, `wag_tenant`, `wag_iss`, `wag_sub`, `wag_resource` |

Google limits `google.subject` to 127 bytes. With `google_subject_claim: sub` (the default), the gateway refuses a
`<registration>:<agent sub>` longer than that rather than truncate it, because truncation could merge two agents. If
your agents' subjects are longer, map `google.subject=assertion.wag_subject_hash` and set
`google_subject_claim: wag_subject_hash`.

## Google side

```sh
gcloud iam workload-identity-pools create agents --location=global
gcloud iam workload-identity-pools providers create-oidc wag-gateway \
  --location=global --workload-identity-pool=agents \
  --issuer-uri=https://wag.example.com \
  --attribute-mapping="google.subject=assertion.sub,attribute.registration=assertion.wag_registration,attribute.policy=assertion.wag_policy,attribute.workspace=has(assertion.wag_workspace) ? assertion.wag_workspace : ''" \
  --attribute-condition="assertion.wag_registration == 'acme'"
```

- **One gateway per pool:** `attribute.policy` bindings trust any provider of the pool whose mapping yields that
  value. Don't add other providers (another gateway, another IdP) to a pool these bindings use.
- **Separate pools:** the federated-token backend (`gcp-direct` above) uses its own pool, `agents-direct`. The gateway
  refuses one pool shared by both kinds of backend.
- **Attribute condition:** accept only the registrations you mean. Every per-agent JWT shares the gateway's issuer;
  the audience keeps them apart (the gateway refuses configurations where two backend types share an audience).
- **Endpoints:** overrides of `sts_endpoint` and `iam_credentials_endpoint` must be `sts.googleapis.com`,
  `iamcredentials.googleapis.com` or a Private Service Connect `*.p.googleapis.com` host unless
  `insecure_dev` is on: a JWT sent elsewhere could be exchanged at Google's STS.
- **Keys:** Google fetches the JWKS from the issuer's discovery document. An issuer Google can't reach, or one with a
  self-signed certificate, can upload its JWKS instead (`--jwk-json-path`, up to 8 keys; update it on rotation).
- **Impersonation:** grant `roles/iam.workloadIdentityUser` on the service account to the principals that may use it.
  Bind by policy so that each gateway policy keeps its own service account:

    ```sh
    gcloud iam service-accounts add-iam-policy-binding bucket-reader@my-project.iam.gserviceaccount.com \
      --role=roles/iam.workloadIdentityUser \
      --member="principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/agents/attribute.policy/bucket-readers"
    ```

    Prefer `attribute.policy` over binding a single agent's `principal://…/subject/…`. A subject binding admits that
    agent under every gateway policy whose tokens reach the pool.

- **Lifetime:** `generateAccessToken` allows at most 1h unless the organization policy
  `constraints/iam.allowServiceAccountCredentialLifetimeExtension` allows up to 12h. The gateway refuses `token_ttl`
  above 1h unless `allow_lifetime_extension: true`.

## `return_federated_token`

Google recommends granting resources to federated principals directly (no service account). With
`return_federated_token: true`, the agent receives the federated token. That token acts as the agent's
federated principal **everywhere that principal has access**. This includes calling `generateAccessToken` on any service
account the principal may impersonate, with the lifetime and scopes the agent chooses. That is why:

- such a backend can't also impersonate: `service_account` and `gcp_service_account` are refused there;
- the gateway refuses a configuration where a federated-token backend and an impersonating backend share a workload
  identity pool. Principals belong to the pool, so a federated token from one could call `generateAccessToken` on the
  other's service accounts. Use a separate pool;
- the token's lifetime is the policy's `token_ttl`, at most 1h;
- you should bind by `attribute.policy` (`principalSet://…/attribute.policy/<policy>`), not by subject alone, so that a
  token from one policy can't use what another policy's principal was granted.

## Errors

| Google says | The agent gets |
| --- | --- |
| STS `invalid_grant`, `unauthorized_client`, 401/403 (attribute condition, audience) | `invalid_grant`, administrator must act |
| STS other 400s (`invalid_scope`, `invalid_request`, …) | `server_error` |
| IAM Credentials 403 (may not impersonate) | `invalid_grant`, administrator must act |
| IAM Credentials 400/404 (lifetime, unknown service account) | `server_error` |
| 5xx, 429 | `temporarily_unavailable` |

## Testing it

There is no Google emulator for STS and IAM Credentials. The backend's tests run against fakes that answer like
Google and verify the JWT's signature, issuer and audience the way the provider would. A real pool and provider are
needed to see Google's side. [examples/gcp](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/gcp) is a
configuration-only example.
