# How it works

![wag-gateway architecture. 1: a grant issuer (Claude Managed Agents, Claude Tag, Defakto or your own) signs a grant for one AI agent. 2: the agent presents it to wag-gateway. 3: the gateway fetches the issuer's public keys. 4: it checks the grant and your policy, using its replay cache. 5: it asks a system for a credential (Vault, OpenBao, Keycloak, Ory Hydra, Microsoft Entra ID, AWS IAM, Google Cloud), or signs its own token. 6: it returns the credential to the agent. 7: the agent calls an MCP server or API, the Kubernetes API, an SSH server or another API with it.](media/architecture.png)

The numbers match the diagram's arrows.

1. **An issuer signs a grant for one agent.** Claude Managed Agents, Claude Tag, an agentic identity provider such as
   Defakto, or your own platform signs a short-lived Workload Authorization Grant (WAG) naming one agent. The agent
   holds no secret of yours.
2. **The agent presents the grant** at wag-gateway's token endpoint, with
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and the `resource` it wants a credential for. It needs no
   client ID and no secret.
3. **The gateway fetches the issuer's public keys** from the issuer's discovery document and JWKS, or uses keys you
   configured, and caches them. It uses only keys from the one issuer registration the grant matches.
4. **It checks the grant, then your policy** (inside the gateway). The issuer (and, for a shared issuer, the tenant)
   must match exactly one registration. The signature must verify with that issuer's keys, and `typ`, audience,
   expiry and lifetime must be valid; see the [security model](security.md). A policy rule must then match the agent
   by tenant, workspace, agent ID, subject or a claim, and list the requested resource and scopes. Only then does the
   replay cache (memory or Redis) record the grant as used, so it works once.
5. **It gets a credential, as itself.** It never forwards the grant:
    - **Vault / OpenBao**: it logs in (with a login JWT it signs for the agent, AppRole or Kubernetes) and gets a
      scoped token, or an SSH certificate through `POST /ssh/sign`.
    - **Keycloak / Ory Hydra**: it signs a fresh assertion for the agent and gets that server's token as a
      confidential client.
    - **Microsoft Entra ID**: it presents its federated credential and gets an Entra token for its app, or for the
      agent's own Agent ID.
    - **AWS IAM**: it signs a web identity token for the agent and calls STS for temporary credentials.
    - **Google Cloud**: it exchanges a JWT for the agent through Workload Identity Federation, then impersonates a
      service account or returns the federated token.
    - **Or no system at all:** it signs its own RFC 9068 access token, which MCP servers, APIs and Kubernetes API
      servers verify against its `/jwks.json`.
6. **It returns the credential to the agent**: short-lived, limited to the policy's lifetime and resource, never
   with a refresh token.
7. **The agent calls the resource** with it: an MCP server or API, the Kubernetes API, an SSH server (with the
   certificate), or the API behind the system from step 5. Those services verify what they receive the way they
   always do.

See [Federation](federation.md) for how each system trusts the gateway. The diagram is generated from
`scripts/diagram/render.cjs` (HTML and SVG rendered with Playwright).
