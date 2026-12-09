# How it works

![wag-gateway architecture: AI agents present a Workload Authorization Grant to wag-gateway, which checks it, applies policy, gets a token from Own JWT, Vault/OpenBao, Microsoft Entra ID or Keycloak/Ory Hydra, and returns it; the agent then calls MCP servers, APIs or SSH servers](media/architecture.png)

Each arrow, left to right:

1. **grant (WAG), jwt-bearer + resource.** The agent's platform (Claude Managed Agents, Claude Tag, or your own) signs a
   short-lived Workload Authorization Grant naming one agent. The agent sends it to wag-gateway's token endpoint with
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and the `resource` it wants a token for. No client id, no
   secret.
2. **Checks the grant.** wag-gateway matches the issuer (and, for a shared issuer, the tenant) to exactly one
   registration you configured, verifies the signature with that issuer's own keys, and checks `typ`, audience,
   expiry and lifetime. See the [security model](security.md).
3. **Applies your policy.** A rule must match the agent by tenant, workspace, agent id, subject or a claim, and list the
   requested resource and scopes. Only then is the grant's `jti` recorded as used.
4. **Backend arrows (both directions).** The gateway gets the token as itself, never forwarding the grant:
    - **Own JWT**: it signs an RFC 9068 access token with its own key.
    - **Vault / OpenBao**: it logs in (a login JWT it signs, AppRole or Kubernetes) and gets a scoped Vault token, or a
      short-lived SSH certificate through `POST /ssh/sign`.
    - **Microsoft Entra ID**: it presents its federated credential and gets an Entra access token for its app, or for
      the agent's own Agent ID.
    - **Keycloak / Ory Hydra**: it re-signs a fresh assertion under its own issuer and gets that server's token as a
      confidential client.
5. **access token or SSH certificate.** The token goes back to the agent: audience-restricted to the resource,
   short-lived, never with a refresh token.
6. **The agent calls** the MCP server or API with the token, or logs in to a server over SSH with the certificate.
   Those services verify what they receive the way they always do.

The diagram is generated from `scripts/diagram/render.cjs` (HTML and SVG rendered with Playwright).
