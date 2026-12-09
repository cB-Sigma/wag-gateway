# Google Cloud (configuration only)

This example **isn't runnable locally**. There is no emulator for Google's STS and IAM Credentials, and Google must
fetch the gateway's keys from a public HTTPS issuer (or have its JWKS uploaded). [`gateway.yaml`](gateway.yaml)
passes `wag-gateway check`; replace the IDs with yours.

The backend's tests run against fakes that answer like `sts.googleapis.com` and `iamcredentials.googleapis.com` and
check the gateway's JWT the way the provider would (signature, issuer, audience). They don't replace a real pool.

## Google side

```sh
gcloud iam workload-identity-pools create agents --location=global
gcloud iam workload-identity-pools providers create-oidc wag-gateway \
  --location=global --workload-identity-pool=agents \
  --issuer-uri=https://wag.example.com \
  --attribute-mapping="google.subject=assertion.sub,attribute.policy=assertion.wag_policy,attribute.workspace=assertion.wag_workspace" \
  --attribute-condition="assertion.wag_registration == 'acme'"

# The bucket-readers policy may impersonate bucket-reader@ (bind by policy, not just by pool):
gcloud iam service-accounts add-iam-policy-binding bucket-reader@my-project.iam.gserviceaccount.com \
  --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/agents/attribute.policy/bucket-readers"

# The federated-token backend has its own pool (the gateway refuses one pool for both kinds):
gcloud iam workload-identity-pools create agents-direct --location=global
gcloud iam workload-identity-pools providers create-oidc wag-gateway \
  --location=global --workload-identity-pool=agents-direct \
  --issuer-uri=https://wag.example.com \
  --attribute-mapping="google.subject=assertion.sub,attribute.policy=assertion.wag_policy" \
  --attribute-condition="assertion.wag_registration == 'acme'"

# The bigquery-direct policy's federated principals get BigQuery access directly:
gcloud projects add-iam-policy-binding my-project --role=roles/bigquery.dataViewer \
  --member="principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/agents-direct/attribute.policy/bigquery-direct"
```

See [docs/backends/gcp.md](../../docs/backends/gcp.md), including why `return_federated_token` is a separate backend.
For people (ID-JAG) the same backend type signs a `person@<identity provider>:<user>` subject; give them their own
pool and set `params.gcp_person_service_account` on each policy for people (see
[For people](../../docs/backends/gcp.md#for-people-id-jag)).
