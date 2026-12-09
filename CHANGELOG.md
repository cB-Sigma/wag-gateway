# Changelog

Each release's notes start with its section here; `release.yml` refuses to
release a version without one and puts GitHub's generated list of pull
requests after it. Use `###` and below inside a section. Changes not yet released go under
`## Unreleased`; rename it to the version before releasing.

## Unreleased

- Install from prebuilt releases: a new [Install](https://cb-sigma.github.io/wag-gateway/install/) page, and an
  install script (`scripts/install.sh`) that checks each binary against `SHA256SUMS`. The README and the quick start
  now use the release binaries or the container image; building from source moved to `CONTRIBUTING.md`.
- `wag-gateway version` and `wag version` print the module version when installed with `go install`.
- **External policy (AuthZEN / OPA): the PDP is asked about everything the credential is issued with.** The
  request now carries the policy's `params` (the Vault role or policies, AWS role, Google service account, Entra or
  upstream scope) and, for a policy's SSH resource, every principal `/ssh/sign` may sign for and the certificate
  lifetime (`resource.properties.ssh_principals`, `ssh_ttl`). Before, a PDP saw only the policy's name, so a rule
  about which role or principals may be used had to restate the gateway's configuration. PDP rules can now refuse
  on these fields directly.
- **External policy at `/ssh/sign`:** the PDP is now asked again for each certificate (`action.name`
  `sign_ssh_certificate`), with its exact principals and lifetime. Before, only the access token was checked, so a
  configuration change between issuing the token and signing could sign principals the PDP never saw.
- External policy: a person's identity at the identity provider (`idp_issuer`, `idp_subject`, and `linked_by`:
  `subject` or `email`) is in the request and the cache key, so a decision is never reused for another identity
  linked to the same user. The same subject is sent at issuance and at `/ssh/sign` (except `entra_azp`, known only
  at issuance). `context.max_token_ttl` gives the longest lifetime the credential may have, which differs
  from `token_ttl` for backends whose downstream system sets it.
- External policy: an `external_policies` entry that no policy uses stops the gateway from starting (it is most
  likely a forgotten `external_policy`). **This can refuse a configuration that started before.**
- External policy: at most `max_concurrent` (default 64) requests in flight to one PDP; with `cache_ttl`, identical
  requests in flight share one call, which is cancelled when no request is waiting for it. Requests with invalid
  UTF-8 are refused.
- Documented what the PDP is asked and why it can't be bypassed: the resource exactly as the token names it (other
  spellings are refused before the PDP is asked), the granted scopes, and no issuance path without the PDP.

## v0.3.0

### Highlights

- **People signed in with Microsoft Entra ID.** A new RFC 8693 token exchange takes the person's Entra access token. The Entra backend's new `on_behalf_of` mode then gets a token for that person from Entra. See [People signed in with Entra](https://cb-sigma.github.io/wag-gateway/guides/entra-obo/). Entra remains agents-only for ID-JAG.
- **People (ID-JAG) on more backends.** AWS (`aws_role_arn`, with SourceIdentity set to the person), Google Cloud (a service account or federated token per person), and Keycloak / Ory Hydra (`upstream_scope` as a ceiling).
- **Documentation pass.** A "Which grant do I need?" page, a guide for each scenario with a complete config and a test, a configuration reference that CI checks against the code, and a troubleshooting page that lists every error and reason.
- **Diagrams.** A plain overview, plus the detailed diagram on How it works.

### Release pipeline

This is the first release built with the bumped actions in `release.yml` (from #13):
- `actions/checkout@v7`, `actions/setup-go@v7`, `actions/attest-build-provenance@v4`
- `docker/login-action@v4`, `docker/setup-qemu-action@v4`, `docker/setup-buildx-action@v4`, `docker/build-push-action@v7`

What I checked after publishing:
- All 18 binaries match `SHA256SUMS`.
- Each binary and the multi-arch image (`ghcr.io/cb-sigma/wag-gateway:v0.3.0`, linux/amd64 and linux/arm64) has SLSA v1 build provenance pointing to `release.yml` at 46c8aed.
- The binaries and the image report `v0.3.0`.

Verify a download with `gh attestation verify <file> --repo cB-Sigma/wag-gateway`.
