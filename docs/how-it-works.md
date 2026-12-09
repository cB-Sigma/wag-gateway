# How it works

The diagram shows what wag-gateway is for and the two grants it accepts, one lane each, with the same five numbered
steps, ending on the right where the credential is used. In teal, a **Workload Authorization Grant (WAG)**: the
agent acts as itself. In orange, an **Identity Assertion JWT Authorization Grant (ID-JAG)**: the agent acts for a
signed-in person.
In grey, step 3 is shared: the gateway asks your system for the credential. Each credential source is tagged with the
grants it supported when the diagram was drawn. Today a WAG works with every backend, and an ID-JAG with every
backend except Microsoft Entra ID: the gateway's own token, Vault / OpenBao (a token or an SSH certificate), AWS,
Google Cloud, and Keycloak / Ory Hydra ([People (ID-JAG)](guides/id-jag.md#backends),
[Which grant do I need?](choosing-a-grant.md)).

![wag-gateway trades an agent's signed ID for a short-lived credential from the systems you already run, with no stored keys. Two lanes read left to right in five numbered steps and end on the right, where the credential is used. Teal, Workload Authorization Grant (WAG), the agent acts as itself: 1, an agent platform (Claude, Defakto or your own) gives your agent a signed ID; 2, your agent presents the ID to wag-gateway; 3, the gateway asks your system; 4, it hands your agent a short-lived credential; 5, your agent uses it at MCP servers, APIs, Kubernetes, SSH, your apps and your cloud, top right. Orange, Identity Assertion JWT Authorization Grant (ID-JAG), the agent acts for a signed-in person: 1, your identity provider (Okta, Entra ID or your own), where the person signs in once, gives your agent or app a signed ID naming the person; 2, your agent or app presents the ID and proves which app it is; 3, the gateway asks your system; 4, it hands back a short-lived credential; 5, your agent or app uses it at SSH servers, which trust the Vault/OpenBao CA, or at your apps, which check the token, bottom right. Grey, step 3, shared by both lanes: the gateway asks your system. Tags show which grant each credential source supports: HashiCorp Vault or OpenBao (a token or an SSH certificate), WAG and ID-JAG; AWS or Google Cloud, WAG; Keycloak or Ory Hydra, WAG; Microsoft Entra ID, WAG; or the gateway signs its own token, WAG and ID-JAG. Inside the gateway: checks the ID, applies your rules (and your policy engine: OPA, Cedar… via AuthZEN), logs who got what. The gateway asks your policy engine "allowed?" and gets "yes / no"; the policy engine can only narrow your rules.](media/architecture.png)

The gateway tells the two grants apart only by the grant's `typ` header:

- An **agent working on its own** presents a Workload Authorization Grant (WAG, `typ: oauth-wag+jwt`).
- An **agent working for a person** (a client acting for someone who signed in) presents an Identity Assertion JWT
  Authorization Grant (ID-JAG, `typ: oauth-id-jag+jwt`) and also authenticates as itself. See
  [People (ID-JAG)](guides/id-jag.md).

1. **It gets a signed ID.**
    - *On its own:* Claude Managed Agents, Claude Tag, an agentic identity provider such as Defakto, or your own
      platform signs a short-lived WAG naming one agent.
    - *For a person:* after the person signs in with single sign-on, your identity provider (Okta, Entra ID or
      another) issues an ID-JAG naming the person and the client that may act for them.
2. **It presents the ID to the gateway** at the token endpoint (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
   optionally `resource` and `scope`). For an SSH certificate, it then sends its SSH public key to `POST /ssh/sign`
   with the access token it got ([SSH certificates](backends/ssh.md)).
    - An agent needs no client ID and no secret.
    - A client acting for a person must also authenticate (`client_secret_basic` or `private_key_jwt`).

    **The gateway checks the ID, then your rules.**

    - *Keys:* the gateway fetches the issuer's public keys (JWKS) from its discovery document, or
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
