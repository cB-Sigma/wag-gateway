# Changelog

Each release's notes start with its section here; `release.yml` refuses to
release a version without one and puts GitHub's generated list of pull
requests after it. Use `###` and below inside a section. Changes not yet released go under
`## Unreleased`; rename it to the version before releasing.

## Unreleased

- **Claude's Enterprise Managed Auth (auto-connect):** a new guide,
  [Claude's Enterprise Managed Auth](https://cb-sigma.github.io/wag-gateway/guides/claude-ema/), for people in a
  Claude Team or Enterprise organization reaching your MCP servers through the gateway, with Claude-issued or
  IdP-issued ID-JAGs and Claude's client metadata document. Tested against Anthropic's documented request and its
  "cases to check before launch".
- New `identity_providers[].email_verified_by_issuer` (with `trust_email`, only on a Claude issuer
  `https://identity.anthropic.com/issuers/<id>`): links by email match when a Claude-issued assertion carries no
  `email_verified`. An explicit `email_verified: false` is still refused.

## v0.3.2

### Email link ids are keyed

When a user is linked by `email`, tokens and downstream claims record an id of the link instead of the address: the
`email_link` claim of the gateway's JWTs (and so of `/ssh/sign`'s checks), and `idjag_email_link` in the AWS,
Google Cloud and Keycloak/Hydra (`upstream`) backends' claims. Until now that id was an unkeyed SHA-256 of the
identity provider and the address, so anyone holding a token or downstream log could confirm a guessed address.
It is now an HMAC-SHA256 keyed by a new secret, `pseudonym_key_file`, that only the gateway holds.

**Upgrading (only if a user is linked by `email`):**

- Create the key once and give every instance the same file, kept across restarts:
  `(umask 077; head -c 32 /dev/urandom | base64 > pseudonym.key)`, then set
  `pseudonym_key_file: /path/to/pseudonym.key`. The gateway refuses to start without it when a user is linked by
  email, and refuses a key shorter than 32 bytes, a trivially weak one, or a file others can access or its group
  can write. Mode `600`, owned by the gateway's user, works. The container image runs as non-root, so for a
  Kubernetes Secret volume set `securityContext.fsGroup` and `defaultMode: 0440` (group read is accepted only on
  Linux, for a group the gateway is in, and not on files with a POSIX access ACL); the default `0644` is refused.
  On Windows the mode isn't checked: restrict the file with its ACL. The key is never derived from the signing key,
  so signing key rotation doesn't change it.
- The ids change once. Access tokens issued by an earlier version to a person linked by email no longer get SSH
  certificates from `/ssh/sign` (the person gets a new token). The AWS, Google Cloud and upstream tokens' claims
  carry new `idjag_email_link` values from this version on.
- Ids recorded before the upgrade (in downstream logs or audit records, or in old tokens) are still the unkeyed
  hashes, which a guessed address can confirm. The new key doesn't protect them: purge or redact them if that
  matters to you.
- Changing the key later changes the ids again, with the same effects.

## v0.3.1

### Security hardening: external policy (AuthZEN / OPA)

An audit of the external policy step. It already failed closed on misconfiguration and errors, asked about the
exact resource the token names (other spellings are refused before the PDP is asked) and the granted scopes, and
had no issuance path around it. These changes close the gaps it found.

- **The PDP is asked about everything the credential is issued with.** The request now carries the policy's
  `params` (the Vault role or policies, AWS role, Google service account, Entra or upstream scope) and, for a
  policy's SSH resource, every principal `/ssh/sign` may sign for and the certificate lifetime
  (`resource.properties.ssh_principals`, `ssh_ttl`). Before, a PDP saw only the policy's name, so a rule about
  which role or principals may be used had to restate the gateway's configuration.
- **`/ssh/sign` asks the PDP again** for each certificate (`action.name` `sign_ssh_certificate`), with its exact
  principals and lifetime. Before, only the access token was checked, so a configuration change between issuing
  the token and signing could sign principals the PDP never saw.
- **A person's identity at the identity provider** (`idp_issuer`, `idp_subject`, `tenant`, and `linked_by`:
  `subject` or `email`) is in the request and the cache key, so a decision is never reused for another identity
  linked to the same user. The same subject is sent at issuance and at `/ssh/sign` (except `entra_azp`, known only
  at issuance). No email address, or anything derived from one, is sent.
- **`context.max_token_ttl`** gives the longest lifetime the credential may have; it differs from `token_ttl` for
  backends whose downstream system sets the lifetime (Entra, and `upstream` with `accept_downstream_lifetime`).
- **Load:** a new `max_concurrent` setting (default 64) bounds the requests the gateway waits on per PDP. With
  `cache_ttl`, identical requests in flight share one call, which is cancelled when no request is waiting for it,
  so clients that hang up can't keep the PDP busy. Requests with invalid UTF-8 are refused.
- **An `external_policies` entry that no policy uses stops the gateway from starting** (most likely a forgotten
  `external_policy`). **This can refuse a configuration that started on v0.3.0.**

[External policy](https://cb-sigma.github.io/wag-gateway/external-policy/) documents what the PDP is asked and why
nothing is issued without it. Review PDP rules that rely on the exact request shape: `resource.properties` now has
`params`, the person subject has new fields, and `entra_oid`/`entra_azp` are kept.

### Install from prebuilt releases

- A new [Install](https://cb-sigma.github.io/wag-gateway/install/) page, and an install script
  (`scripts/install.sh`) that checks each binary against `SHA256SUMS`; their build provenance can be verified
  with `gh attestation verify --signer-workflow`. The README and the quick start use the release binaries or the
  container image; building from source moved to `CONTRIBUTING.md`.
- `wag-gateway version` and `wag version` print the module version when installed with `go install`.
- Release candidates (`-rc.N`) are published as prereleases and don't get the image's `latest` tag. After each
  release, the workflow runs the quick start with the published binaries and image and checks their provenance.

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
