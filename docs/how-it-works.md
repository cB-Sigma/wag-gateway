# How it works

The diagram shows everything around wag-gateway and the five steps of a request. The highlighted path is an app acting
for a person (Alice's desk-agent) getting an SSH certificate; an agent working on its own (triage-bot) takes the same
steps in grey.

![wag-gateway architecture. At the top, managed: agent platforms (Claude Managed Agents, Claude Tag, Defakto or your own) sign a grant (WAG) naming one agent, and the company sign-in (Okta, Entra ID or your own), where Alice signs in once, signs a grant (ID-JAG) naming her and the app. Highlighted path: the app desk-agent, acting for Alice, gets that signed ID (1) and presents it to wag-gateway, then an SSH public key (2); the gateway asks HashiCorp Vault for a credential (3), gets an SSH certificate and hands it back (4); the app uses it on your SSH servers, which trust the Vault/OpenBao SSH CA (5). The AI agent triage-bot, working on its own, does the same with its WAG. The gateway fetches the issuers' public keys. Self-hosted: wag-gateway (agent grants, person grants, client authentication, your rules, replay protection, audit log, own signed tokens, SSH certificates, cloud credentials, conformance suite; it never forwards the grant, every credential is short-lived, your policy engine can only narrow your rules, it fails closed on any error, and it logs which agent, or which person via which app); on the left the systems it asks: your policy engine (OPA, Cedar… via AuthZEN), asked allowed? and answering yes or no, then HashiCorp Vault, OpenBao, Keycloak and Ory Hydra; on the right your servers and APIs: SSH servers, and MCP servers, Kubernetes and APIs, which fetch the gateway's public keys to check its tokens. At the bottom, managed: Microsoft Entra ID (Entra token through the gateway's federated credential), AWS IAM (temporary credentials from STS for a web identity token it signs) and Google Cloud (a short-lived token through Workload Identity Federation for a JWT it signs).](media/architecture.png)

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
