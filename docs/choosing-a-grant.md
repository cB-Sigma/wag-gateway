# Which grant do I need?

wag-gateway's token endpoint accepts two kinds of grant, told apart only by the grant's `typ` header. Which one you
need depends on **who the token is for**.

![wag-gateway trades a signed ID for a short-lived credential from the systems you already run. Top lane, teal: a Workload Authorization Grant (WAG), an agent acting as itself, signed by an agent platform. Bottom lane, orange: an Identity Assertion JWT Authorization Grant (ID-JAG), an agent or app acting for a signed-in person, signed by the person's identity provider, with the client also proving which app it is. Both lanes go through the same checks, rules and optional policy engine, and end with a credential used at MCP servers, APIs, Kubernetes, SSH servers and clouds.](media/architecture.png)

The diagram's credential tags show what each lane supported when it was drawn; the table below is the current list.

## In short

| | **WAG** | **ID-JAG** | **Entra on-behalf-of** | **CIMD clients** |
| --- | --- | --- | --- | --- |
| The token is for | an agent, acting as itself | a person, with a client acting for them | a person signed in with Entra ID | (not a grant) |
| Who signs the grant | the agent platform: Claude Managed Agents, Claude Tag, Defakto, your own | the person's identity provider: Okta, Entra ID, ... | Entra ID (the user's own token) | |
| Client authentication | none | required: `client_secret_basic` or `private_key_jwt` | | the ID-JAG client, identified by a metadata document URL |
| Gateway configuration | `issuers`, policies with `issuer` | `identity_providers`, `clients`, `users`, policies with `identity_provider` | | `cimd` |
| `typ` | `oauth-wag+jwt` | `oauth-id-jag+jwt` | | |
| Status | live in Claude (beta); individual IETF draft | OAuth WG draft | **coming in v0.3.0** | IETF draft; opt-in |
| Guide | [Claude Managed Agents](guides/claude-managed-agents.md), [Claude Tag](guides/claude-tag.md), [Self-hosted or Defakto](guides/self-hosted-issuer.md) | [ID-JAG with Okta, Entra or Keycloak](guides/idjag-okta.md) | [Entra on-behalf-of](guides/entra-obo.md) | [CIMD clients](guides/cimd.md) |

## Questions to ask

1. **Is there a person behind the request?**
    - **No**: the agent runs on its own (a scheduled job, a triage bot, an agent in a Slack channel). Use a **WAG**.
      The platform signs a short-lived grant naming the agent; you trust the platform's issuer once and write policy
      per agent or workspace. No secret per agent.
    - **Yes**: an agent or app works on behalf of someone who signed in. Use an **ID-JAG**: the person's identity
      provider vouches that this client may act for this person. The token names the person (`sub`, a local user)
      and the client (`act`), and the audit log says `person alice via client desk-agent`.
2. **For ID-JAG: how do clients identify themselves?** Register each in `clients` (a secret or a key set), or, if
   clients publish a **Client ID Metadata Document**, enable [`cimd`](guides/cimd.md) and list the URLs you accept.
3. **For people signed in with Entra ID who need Entra tokens:** Entra's on-behalf-of flow exchanges an Entra-issued
   user token; an ID-JAG isn't one. That is [being built](guides/entra-obo.md) for v0.3.0. Today, Entra tokens are
   available for agents only.

## What each grant can get

| Credential | WAG (agents) | ID-JAG (people) |
| --- | --- | --- |
| The gateway's own JWT (`jwt`, `subject: prefixed`) | yes | yes |
| Vault / OpenBao token | yes | yes (token mode) |
| SSH certificate | yes | yes (the person's own principals) |
| AWS credentials | yes | yes (with the user as source identity) |
| Google Cloud token | yes | yes (own pool or service account) |
| Keycloak / Ory Hydra token | yes | yes (`grant: jwt_bearer`) |
| Microsoft Entra token | yes (app-only, or Agent ID) | no (see [Entra on-behalf-of](guides/entra-obo.md)) |

One gateway can serve both kinds at the same token endpoint. An issuer URL is either an agent platform (`issuers`) or
an identity provider (`identity_providers`), never both.
