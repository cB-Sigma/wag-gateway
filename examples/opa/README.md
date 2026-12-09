# Open Policy Agent

wag-gateway asks [Open Policy Agent](https://www.openpolicyagent.org/) before it issues a token. The gateway's own
policy allows every agent of the demo workspace to get a token for the reports API. OPA (`policy/wag.rego`) then
allows only `agent_011demo`, and only `reports:read`. A refusal from OPA means no token (`invalid_grant`); OPA being unreachable also means no token (`temporarily_unavailable`, 503, so the agent may retry).

```sh
../common/setup.sh        # builds the wag CLI and the demo issuer keys
docker compose up -d
./run.sh
docker compose down
```

The request OPA receives as `input` is an OpenID AuthZEN access evaluation (subject, action, resource, context). See
[External policy](../../docs/external-policy.md).
