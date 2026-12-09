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
