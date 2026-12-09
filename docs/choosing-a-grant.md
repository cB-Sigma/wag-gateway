# Which grant do I need?

wag-gateway's token endpoint accepts two kinds of grant, told apart only by the grant's `typ` header, and, when
configured, an RFC 8693 token exchange of a person's Microsoft Entra access token. Which one you
need depends on **who the token is for**.

![wag-gateway trades a signed ID for a short-lived credential from the systems you already run. Top lane, teal: a Workload Authorization Grant (WAG), an agent acting as itself, signed by an agent platform. Bottom lane, orange: an Identity Assertion JWT Authorization Grant (ID-JAG), an agent or app acting for a signed-in person, signed by the person's identity provider, with the client also proving which app it is. Both lanes go through the same checks, rules and optional policy engine, and end with a credential used at MCP servers, APIs, Kubernetes, SSH servers and clouds.](media/architecture.png)

The diagram's credential tags show which grant each source supports; the table below gives the details.

## In short

| | **WAG** | **ID-JAG** | **Entra on-behalf-of** | **CIMD clients** |
| --- | --- | --- | --- | --- |
| The token is for | an agent, acting as itself | a person, with a client acting for them | a person signed in with Entra ID | (not a grant) |
| Who signs the grant | the agent platform: Claude Managed Agents, Claude Tag, Defakto, your own | the person's identity provider: Okta, Entra ID, ... | Entra ID (the user's own token) | |
| Client authentication | none | required: `client_secret_basic` or `private_key_jwt` | required: `client_secret_basic` or `private_key_jwt`, and the token's `azp` must be bound to that client | the ID-JAG client, identified by a metadata document URL |
| Gateway configuration | `issuers`, policies with `issuer` | `identity_providers`, `clients`, `users`, policies with `identity_provider` | `entra_people`, `clients`, `users`, policies with `identity_provider` (an `entra_people` name) | `cimd` |
| `typ` | `oauth-wag+jwt` | `oauth-id-jag+jwt` | (not a grant: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, a v2.0 Entra access token for the gateway's app) | |
| Status | live in Claude (beta); individual IETF draft | OAuth WG draft | new; tested against a fake Entra only | IETF draft; opt-in |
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
3. **For people signed in with Entra ID:** a client that holds the person's Entra access token for the gateway's
   application exchanges it at the token endpoint ([People signed in with Entra](guides/entra-obo.md)). The gateway
   gets an Entra token for a fixed downstream scope with Entra's on-behalf-of flow, or any other credential for
   people. An ID-JAG can't be exchanged on behalf of the person: Entra's on-behalf-of flow needs Entra's own user
   token.

## What each grant can get

| Credential | WAG (agents) | ID-JAG (people) | Entra token exchange (people signed in with Entra) |
| --- | --- | --- | --- |
| The gateway's own JWT (`jwt`, `subject: prefixed`) | yes | yes | yes |
| Vault / OpenBao token | yes | yes (token mode) | yes (token mode) |
| SSH certificate | yes | yes (the person's own principals) | yes |
| AWS credentials | yes | yes (with the user as source identity) | yes |
| Google Cloud token | yes | yes (own pool or service account) | yes |
| Keycloak / Ory Hydra token | yes | yes (`grant: jwt_bearer`) | yes (`grant: jwt_bearer`) |
| Microsoft Entra token | yes (app-only, or Agent ID) | no | yes: on-behalf-of, `mode: on_behalf_of` ([guide](guides/entra-obo.md)) |

One gateway can serve both kinds at the same token endpoint. An issuer URL is either an agent platform (`issuers`) or
an identity provider (`identity_providers`), never both.
