# AWS (STS emulated with moto)

An agent exchanges a grant for **temporary AWS credentials** for an IAM role. IAM trusts the gateway as an OIDC
provider, and the gateway calls STS `AssumeRoleWithWebIdentity` for the agent with a short, signed web identity
token. The gateway holds no AWS key.

```
agent ──grant──▶ wag-gateway ──web identity JWT (sub = demo:<agent>)──▶ STS AssumeRoleWithWebIdentity ──▶ credentials ──▶ agent
client ──ID-JAG for alice──▶ wag-gateway ──web identity JWT (sub = person@corp:alice)──▶ STS ──▶ credentials ──▶ client
```

People work too: a client acting for a person presents an ID-JAG from the person's identity provider (a mock one
here) and gets a session of the people's own role, named after the person and the client, with the person as source
identity.

> **What is emulated.** STS and IAM here are [moto](https://github.com/getmoto/moto), an emulator. moto **doesn't
> verify the web identity token or evaluate the role's trust policy**: it accepts any token. This example therefore
> shows the protocol, the credential format, the per-agent and per-person session names and both output modes, **not
> IAM's trust decision**. The trust side ([`trust-policy.json`](trust-policy.json) and
> [`trust-policy-people.json`](trust-policy-people.json): `aud` and `sub` conditions, `sts:TagSession`,
> `sts:SetSourceIdentity`) is what you configure in a real account; see [docs/backends/aws.md](../../docs/backends/aws.md).

## Run

```sh
../common/setup.sh            # once
docker compose up -d
./run.sh                      # runs ./aws-setup.sh (OIDC provider + role in moto) first
docker compose down -v
```

`run.sh` checks:
1. The grant gets credentials in `credential_process` format (`issued_token_type` `urn:wag-gateway:token-type:aws-credentials`), valid for 15 minutes.
2. `GetCallerIdentity` with them returns `assumed-role/wag-agents/demo@agent_011demo.<hash>`: the session is named after the agent.
3. `wag redeem -aws-credential-process` prints exactly what an AWS `credential_process` must print.
4. With `output: web_identity_token`, the agent gets the JWT (`aud` `sts.amazonaws.com`, role and duration bound in its claims) and calls STS itself.
5. A client acting for `alice` (an ID-JAG, client secret authentication) gets credentials for `wag-people`, the
   policy's `aws_role_arn`, never the agents' `role_arn`; the session is `assumed-role/wag-people/alice+desk-agent.<hash>`.
6. A replayed grant is refused.

## Against a real account

```sh
aws iam create-open-id-connect-provider --url https://wag.example.com --client-id-list sts.amazonaws.com
aws iam create-role --role-name wag-agents --assume-role-policy-document file://trust-policy.json
```

Then drop `sts_endpoint` (or set `region`) in [`gateway.yaml`](gateway.yaml), serve the gateway at its public `https`
issuer with a stable ES256 key, and point `trust-policy.json` at your issuer and registration.
