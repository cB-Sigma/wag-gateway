# Microsoft Entra ID (configuration only)

This example **isn't runnable locally**. Entra must fetch the gateway's OpenID configuration and keys from a
public HTTPS issuer, and the tokens come from a real tenant. [`gateway.yaml`](gateway.yaml) passes
`wag-gateway check`; replace the placeholder IDs with yours.

Entra can't accept a WAG itself. The gateway validates the grant and the policy, then gets an Entra token with its
**own federated credential**, so there is no client secret anywhere.

## App mode

Every agent the policy admits gets a token for one app registration. Entra sees one identity; the gateway's log
records which agent each token went to.

1. Serve the gateway at a public HTTPS issuer (here `https://wag.example.com`) with a stable `signing.key_file`.
2. In the app registration, add a **federated identity credential**:
   - Issuer: `https://wag.example.com`
   - Subject: `urn:wag-gateway:backend:entra` (`urn:wag-gateway:backend:<backend name>`)
   - Audience: `api://AzureADTokenExchange`

   With the Azure CLI:

   ```sh
   az ad app federated-credential create --id 11111111-1111-1111-1111-111111111111 --parameters '{
     "name": "wag-gateway", "issuer": "https://wag.example.com",
     "subject": "urn:wag-gateway:backend:entra", "audiences": ["api://AzureADTokenExchange"]}'
   ```
3. Grant the app the API permissions (app roles) the agents need. Entra's app roles, not the policy's scopes, decide
   what the token can do.

## Agent ID mode (preview)

Each WAG agent maps to its own [Entra agent identity](https://learn.microsoft.com/entra/agent-id/); unmapped agents
are refused. Configure the federated credential on the **agent identity blueprint** (`client_id`) as above, and list
the mappings under `agents:`. Agent ID is in preview and may change.

See [docs/backends/entra.md](../../docs/backends/entra.md) for credential sources (`managed_identity`, AKS `file`)
and token caching.
