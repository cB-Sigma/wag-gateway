# Google Cloud

Agents, and clients acting for people, get a **Google Cloud access token** through Workload Identity Federation. A
workload identity pool trusts the gateway's issuer; for each request the gateway signs a short JWT, exchanges it at
Google's STS and impersonates a service account (or returns the federated token). No Google credential is stored.
Reference, including every claim and the pool rules: [Google Cloud backend](../backends/gcp.md).

!!! note "What has been tested"
    There is no emulator for Google's STS and IAM Credentials. The backend's tests run against **fakes** that answer
    like Google and verify the JWT the way a provider would. Nothing here has run against a real project in CI;
    [examples/gcp](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/gcp) is configuration only.

## Configuration

Agents and people use **separate pools**, so a person's JWT can't even be exchanged at the agents' provider.

```yaml
issuer: https://wag.example.com            # Google must reach its discovery document (or upload the JWKS)
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem   # ES256: Google doesn't accept EdDSA

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}

backends:
  - name: default
    type: jwt
  - name: gcp
    type: gcp
    config:
      workload_identity_provider: projects/123456789012/locations/global/workloadIdentityPools/agents/providers/wag-gateway
      service_account: agents-reader@my-project.iam.gserviceaccount.com   # agents' default
  - name: gcp-people
    type: gcp
    config:
      workload_identity_provider: projects/123456789012/locations/global/workloadIdentityPools/people/providers/wag-gateway

policies:
  - name: bucket-readers
    issuer: acme
    match: {workspace: [wrkspc_data]}
    resources: [https://gcp.example.com/bucket-readers]
    backend: gcp
    token_ttl: 10m                         # = the service account token's lifetime (at most 1h by default)
    params:
      gcp_service_account: bucket-reader@my-project.iam.gserviceaccount.com
      gcp_scopes: https://www.googleapis.com/auth/devstorage.read_only

  - name: people-bigquery
    identity_provider: corp
    match: {users: [alice], clients: [desk-agent]}
    resources: [https://gcp.example.com/bigquery]
    backend: gcp-people
    token_ttl: 10m
    params:
      gcp_person_service_account: people-bq@my-project.iam.gserviceaccount.com   # never one agents use

identity_providers:
  - name: corp
    issuer: https://acme.okta.com
    keys: {discovery: true}
clients:
  - client_id: desk-agent
    auth_method: client_secret_basic
    secret_file: /run/secrets/desk-agent
users:
  - name: alice
    links: [{identity_provider: corp, subject: 00u1a2b3c4d5e6f7}]
```

## Set up Google Cloud

```sh
# Agents
gcloud iam workload-identity-pools create agents --location=global
gcloud iam workload-identity-pools providers create-oidc wag-gateway \
  --location=global --workload-identity-pool=agents --issuer-uri=https://wag.example.com \
  --attribute-mapping="google.subject=assertion.sub,attribute.registration=assertion.wag_registration,attribute.policy=assertion.wag_policy" \
  --attribute-condition="assertion.subject_type == 'agent' && assertion.wag_registration == 'acme'"
gcloud iam service-accounts add-iam-policy-binding bucket-reader@my-project.iam.gserviceaccount.com \
  --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/agents/attribute.policy/bucket-readers"

# People
gcloud iam workload-identity-pools create people --location=global
gcloud iam workload-identity-pools providers create-oidc wag-gateway \
  --location=global --workload-identity-pool=people --issuer-uri=https://wag.example.com \
  --attribute-mapping="google.subject=assertion.sub,attribute.user=assertion.idjag_user,attribute.client=assertion.client_id,attribute.policy=assertion.idjag_policy" \
  --attribute-condition="assertion.subject_type == 'person' && assertion.idjag_identity_provider == 'corp' && assertion.client_id in ['desk-agent']"
gcloud iam service-accounts add-iam-policy-binding people-bq@my-project.iam.gserviceaccount.com \
  --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/people/attribute.policy/people-bigquery"
```

- **Bind by `attribute.policy`**, so each gateway policy keeps its own service account. A binding on one subject
  admits that agent or person under every policy whose tokens reach the pool.
- Grant the service accounts what they may do (the bucket, BigQuery) as usual.
- `google.subject` holds at most 127 bytes; for longer subjects set `google_subject_claim: wag_subject_hash` and map
  `google.subject=assertion.wag_subject_hash`.
- Token lifetimes above 1h need `allow_lifetime_extension: true` and Google's organization policy
  `constraints/iam.allowServiceAccountCredentialLifetimeExtension`.

## Test it

With a [stand-in issuer](index.md#stand-in-issuer) registered as `acme` on a staging gateway:

```sh
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_data |
  wag redeem -json -resource https://gcp.example.com/bucket-readers https://wag.example.com/token > out.json
jq '.body | {gcp_service_account, gcp_scopes, expires_in}' out.json
curl -s -H "Authorization: Bearer $(jq -r .body.access_token out.json)" \
  "https://storage.googleapis.com/storage/v1/b/my-bucket/o?maxResults=1"
```

For a person, redeem an ID-JAG for `https://gcp.example.com/bigquery` as in
[ID-JAG with Okta](idjag-okta.md#test-it).

**Success:** `HTTP 200`, a bearer `access_token` for the service account, with `gcp_service_account` and `gcp_scopes`
in the response (`scope` stays the policy's own scopes). The gateway's audit line has a `principal` attribute:
`serviceAccount:<service account> via principal://iam.googleapis.com/<pool>/subject/<google.subject>`.

**Failure:**

| Answer | Cause |
| --- | --- |
| `invalid_grant`, "the downstream identity system refused this agent" (people: "...refused the token request") | STS `invalid_grant` / `unauthorized_client` / 401 / 403 (attribute condition, audience, issuer keys), or IAM Credentials 403 (no `workloadIdentityUser` binding for this principal) |
| `server_error` | other STS 400s, IAM Credentials 400/404 (lifetime, unknown service account) |
| `temporarily_unavailable` (503) | Google 5xx or 429 |
