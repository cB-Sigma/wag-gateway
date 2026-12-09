# People signed in with Entra (on-behalf-of)

!!! warning "Coming in v0.3.0"
    This is being built on a separate branch and is not in the current release. See the
    [pull requests](https://github.com/cB-Sigma/wag-gateway/pulls) for its status. Nothing on this page works yet.

The `entra` backend today issues Entra tokens for **agents** only ([Entra for agents](entra-agents.md)). It can't serve
policies for people through ID-JAG: Entra's on-behalf-of flow exchanges an **Entra-issued** user token, and an ID-JAG
from another identity provider isn't one.

Until then, for a person signed in with Entra ID:

- if your Entra set-up issues ID-JAGs, accept them as in [ID-JAG with Okta, Entra or Keycloak](idjag-okta.md) and
  issue the gateway's own token, a Vault token, an SSH certificate, AWS or Google Cloud credentials, or a Keycloak or
  Hydra token;
- for Entra-protected APIs, use Entra's own on-behalf-of flow in your application.
