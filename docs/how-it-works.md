# How it works

The diagram shows what wag-gateway is for and the two flows through it. In teal, an agent working on its own
(triage-bot) gets cloud credentials or a token; in orange, an app acting for a person (Alice's desk-agent) gets an SSH
certificate; in violet, an agent working on its own gets a token from the identity provider you already run instead.

![wag-gateway trades an agent's signed ID for a short-lived credential from the systems you already run. On the left, who vouches: an agent platform (Claude, Defakto or your own) gives the agent triage-bot a signed ID; your identity provider (Okta, Entra ID or your own), where Alice signs in once, gives desk-agent, an app acting for Alice, a signed ID for her. Each caller holds no stored keys and presents its signed ID to wag-gateway, which checks the ID, applies your rules (and your policy engine: OPA, Cedar… via AuthZEN, which can only narrow them) and logs who got what. The gateway gets a credential from a system you already run and hands it back, short-lived: for triage-bot, temporary credentials from AWS or Google Cloud, a token from Keycloak, Entra ID or Ory Hydra that your apps already trust, or the gateway's own token; for Alice, an SSH certificate from HashiCorp Vault or OpenBao. The caller uses it at MCP servers, APIs and Kubernetes, or at SSH servers that trust the Vault/OpenBao SSH CA.](media/architecture.png)

The gateway tells the two lanes apart only by the grant's `typ` header:

- An **agent working on its own** presents a Workload Authorization Grant (WAG, `typ: oauth-wag+jwt`).
- An **agent working for a person** (a client acting for someone who signed in) presents an Identity Assertion JWT
  Authorization Grant (ID-JAG, `typ: oauth-id-jag+jwt`) and also authenticates as itself. See
  [People (ID-JAG)](guides/id-jag.md).

1. **It gets a signed ID.**
    - *On its own:* Claude Managed Agents, Claude Tag, an agentic identity provider such as Defakto, or your own
      platform signs a short-lived WAG naming one agent.
    - *For a person:* after the person signs in with single sign-on, your identity provider (Okta, Entra ID or
      another) issues an ID-JAG naming the person and the client that may act for them.
2. **It shows the ID to the gateway** at the token endpoint (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
   optionally `resource` and `scope`). For an SSH certificate, it then sends its SSH public key to `POST /ssh/sign`
   with the access token it got ([SSH certificates](backends/ssh.md)).
    - An agent needs no client ID and no secret.
    - A client acting for a person must also authenticate (`client_secret_basic` or `private_key_jwt`).

    **The gateway checks the ID, then your rules.**

    - *Keys:* the dashed arrows at the top. The gateway fetches the issuer's public keys (JWKS) from its discovery document, or
      uses keys you configured. An issuer is either an agent platform or an identity provider, never both.
    - *Checks:* the signature, `typ`, audience, expiry and lifetime must be valid, and the `jti` must not have been
      used before (replay cache, memory or Redis). For a person, the grant must also name the client that
      authenticated. See the [security model](security.md).
    - *Your rules:* a policy must allow this agent (by tenant, workspace, agent ID, subject or a claim), or this
      person (linked to a local user in `users`) with this client, for the resource and scopes requested.
    - *Your policy engine (optional):* only if your rules allow, the gateway also asks your own policy engine (Open
      Policy Agent, or any OpenID AuthZEN PDP such as Cedar or Cerbos). It can only say no to what your rules allow,
      and if it can't be reached, the answer is no. See [External policy](external-policy.md).
3. **It gets or signs the credential**, always as itself; it never forwards the grant.
    - **Vault / OpenBao**: a scoped token through a per-agent or per-person login, or an SSH certificate through
      `POST /ssh/sign`.
    - **Keycloak / Ory Hydra**: that server's token, using an assertion the gateway signs.
    - **Microsoft Entra ID**: an Entra token, through the gateway's federated credential.
    - **AWS IAM**: temporary credentials from STS, using a web identity token the gateway signs.
    - **Google Cloud**: a federated token, or a service-account token through impersonation.
    - **Or no system at all**: the gateway signs its own RFC 9068 access token, which MCP servers, APIs and
      Kubernetes verify against its `/jwks.json`. A person's token has the local user as `sub` and the client in
      `client_id` and `act`.
4. **It hands the credential back**: short-lived, limited to the policy's lifetime and resource, never with a
   refresh token. Each issuance is logged: `agent triage-bot`, or `person alice via client desk-agent`.
5. **The caller uses it** on your servers and APIs: an MCP server, the Kubernetes API, an SSH server (with the
   certificate), or an API behind Entra, Keycloak, AWS or Google. They verify it the way they always do.

See [Federation](federation.md) for how each system trusts the gateway. The diagram is generated from
`scripts/diagram/render.cjs` (HTML and SVG rendered with Playwright).
