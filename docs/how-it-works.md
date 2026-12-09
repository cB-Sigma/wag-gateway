# How it works

This is the detailed picture: every system wag-gateway talks to, and each step of a token request, numbered.
The two lanes on the left are the two kinds of caller. At the top, an AI agent acts as itself. Below it, a client
acts for a person who signed in. Both use the same gateway. For the short version, see the [overview](index.md).

![wag-gateway architecture, two paths. Agents: a grant issuer (Claude Managed Agents, Claude Tag, Defakto or your own) signs a Workload Authorization Grant for one AI agent (1), which presents it to wag-gateway (2). People: an enterprise identity provider (Okta, Entra ID or yours) issues an ID-JAG after the person signs in (1), and a client acting for that person presents it with its own credentials (2). The gateway fetches the issuers' public keys (3), checks the grant and your policy using its replay cache (4), asks a system for a credential (Vault, OpenBao, Keycloak, Ory Hydra, Microsoft Entra ID, AWS IAM, Google Cloud) or signs its own token (5), and returns the credential (6). The agent or client then calls an MCP server or API, the Kubernetes API, an SSH server, or an API behind Entra, Keycloak, AWS or Google (7).](media/architecture.png)

The numbers match the diagram's arrows. There are two paths into the same token endpoint, told apart only by the
grant's `typ`:

- An **agent** acting as itself, with a Workload Authorization Grant (WAG).
- A **client acting for a person**, with an Identity Assertion JWT Authorization Grant (ID-JAG; see
  [People (ID-JAG)](guides/id-jag.md)).

1. **A grant is signed.**
    - *Agents:* Claude Managed Agents, Claude Tag, an agentic identity provider such as Defakto, or your own platform
      signs a short-lived WAG naming one agent. The agent holds no secret of yours.
    - *People:* after the person signs in with single sign-on, your enterprise identity provider (Okta, Entra ID or
      another) issues an ID-JAG saying this client may act for this person at the gateway.
2. **The grant is presented** at wag-gateway's token endpoint, with
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and, optionally, the `resource` it wants a credential
   for.
    - An agent needs no client ID and no secret.
    - A client acting for a person must also authenticate as itself, with `client_secret_basic` or `private_key_jwt`.
3. **The gateway fetches the issuer's public keys** from the issuer's discovery document and JWKS, or uses keys you
   configured, and caches them. It uses only keys from the one registration the grant matches. An issuer is either
   an agent grant issuer or an enterprise identity provider, never both.
4. **It checks the grant, then your policy** (inside the gateway). The issuer (and, for a shared issuer, the tenant)
   must match exactly one registration. The signature must verify with that issuer's keys, and `typ`, audience,
   expiry and lifetime must be valid; see the [security model](security.md). A policy rule must then match the agent
   by tenant, workspace, agent ID, subject or a claim, and list the requested resource and scopes.

   For a person, the grant must also name the client that authenticated, and the person must be linked to a local
   user in your `users` table. A policy for people must then allow that user, with that client, for the resource.

   Only then does the replay cache (memory or Redis) record the grant as used, so it works once.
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
      servers verify against its `/jwks.json`. A person's token has the local user as `sub` and the client in
      `client_id` and `act`.
6. **It returns the credential** to the agent or client: short-lived, limited to the policy's lifetime and resource, never
   with a refresh token.
7. **The agent or client calls the resource** with it: an MCP server or API, the Kubernetes API, an SSH server (with the
   certificate), or an API behind Entra, Keycloak, AWS or Google (the systems from step 5). Those services verify what they receive the way they
   always do. Every token is logged: which agent, or which person through which client.

See [Federation](federation.md) for how each system trusts the gateway. The diagram is generated from
`scripts/diagram/render.cjs` (HTML and SVG rendered with Playwright).
