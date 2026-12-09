# AWS

The `aws` backend gives an admitted agent **temporary AWS credentials for an IAM role**. AWS IAM trusts the gateway as
an OpenID Connect identity provider, the same way it trusts GitHub Actions or EKS. For each request the gateway signs a
short web identity token for the agent and calls STS `AssumeRoleWithWebIdentity`. That call needs no AWS credentials,
so **no AWS key is stored anywhere**.

```yaml
signing:
  key_file: /run/secrets/wag-signing-key.pem   # ES256: STS accepts RS*/ES*, not EdDSA
max_token_ttl: 1h                              # STS sessions last at least 15 minutes

backends:
  - name: aws
    type: aws
    config:
      region: eu-west-1                       # regional STS endpoint (recommended); or sts_endpoint
      role_arn: arn:aws:iam::123456789012:role/wag-agents   # default role
      # audience: sts.amazonaws.com           # a client ID of the IAM OIDC provider (default)
      # output: credentials                   # or web_identity_token
      # session_tags: [workspace, agent_id, policy]

policies:
  - name: s3-readers
    issuer: acme
    match: {workspace: [wrkspc_data]}
    resources: [https://aws.example.com/s3-readers]   # an identifier for this grant; see below
    backend: aws
    token_ttl: 15m                             # = DurationSeconds; at least 15m, at most 12h
    params:
      aws_role_arn: arn:aws:iam::123456789012:role/s3-readers        # overrides role_arn
      aws_session_policy: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::reports/*"}]}'
      # aws_policy_arns: arn:aws:iam::aws:policy/ReadOnlyAccess      # up to 10, comma-separated
```

`role_arn`, like every backend setting a policy can override, is a default, not a ceiling: a policy's
`aws_role_arn` replaces it.

Session policies narrow the role; they never widen it. `aws_session_policy` and `aws_policy_arns` are a *union*: the
session may do what any of them allows (within the role), so add policy ARNs only to widen what the inline policy
allows. A narrowing holds only if no other gateway policy reaches the same role without it, since the agent could ask
for that policy instead. The gateway therefore refuses a role reached by several policies when some of them narrow it,
unless every backend involved sets `session_tags: [policy]` (and the role's trust policy conditions on
`aws:RequestTag/wag_policy`).

## The response

```json
{
  "access_token": "<the session token>",
  "token_type": "N_A",
  "issued_token_type": "urn:wag-gateway:token-type:aws-credentials",
  "expires_in": 900,
  "aws_role_arn": "arn:aws:iam::123456789012:role/s3-readers",
  "aws_credentials": {
    "Version": 1,
    "AccessKeyId": "ASIA...",
    "SecretAccessKey": "...",
    "SessionToken": "...",
    "Expiration": "2026-12-09T10:15:00Z"
  }
}
```

`aws_credentials` is exactly the output format of an AWS
[`credential_process`](https://docs.aws.amazon.com/cli/v1/userguide/cli-configure-sourcing-external.html), so the
AWS CLI and SDKs can use the gateway directly:

```ini
# ~/.aws/config of the agent's runtime
[profile agent]
credential_process = sh -c 'get-grant | wag redeem -aws-credential-process -resource https://aws.example.com/s3-readers https://wag.example.com/token'
```

`get-grant` stands for however the agent's platform hands it a fresh grant. `wag redeem -aws-credential-process` prints only
`aws_credentials` and exits non-zero, without echoing the response, on any error.

`token_type` is `N_A` (RFC 8693), because the session token isn't a bearer token on its own. The gateway never logs any
of the credentials.

## The web identity token

| Claim | Value |
| --- | --- |
| `iss` | the gateway's issuer (the IAM OIDC provider's URL) |
| `sub` | `<registration>:<agent sub>`, e.g. `acme:wimse://identity.anthropic.com/issuers/iss_abc/agent/agent_1` |
| `aud` | `audience` (default `sts.amazonaws.com`) |
| `exp` | at most 5 minutes after `iat` |
| `https://aws.amazon.com/roles` | `[<the policy's role>]`: STS refuses the token for any other role |
| `https://aws.amazon.com/session_duration` | the policy's `token_ttl`: sessions made with the token can't last longer |
| `https://aws.amazon.com/role_session_name` | the session name below: STS refuses any other |
| `https://aws.amazon.com/tags` | with `session_tags`: principal tags `wag_workspace`, `wag_agent_id`, `wag_registration`, `wag_tenant`, `wag_policy` |
| `wag_*` | the agent's issuer, subject, tenant, workspace, agent ID, registration, policy and resource |

The three `https://aws.amazon.com/…` binding claims are documented in the
[AssumeRoleWithWebIdentity API reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
(under `RoleArn`, `DurationSeconds` and `RoleSessionName`). Add `"Bool": {"sts:RoleAuthorizedByIdp": "true"}` to the
trust policy, so the role refuses any token that doesn't name it.

A session tag whose value is empty (an agent without a workspace, say) is omitted. Write trust conditions that require
a value (`StringEquals`), not ones that only exclude values.

`RoleSessionName` is `<registration>@<agent_id>.<hash>`. The hash covers the registration and the full subject, so two
agents never share a session name, and CloudTrail and `aws:userid` identify each agent.

Session tag values are never rewritten. A value AWS can't carry (characters outside `[\p{L}\p{Z}\p{N}_.:/=+\-@]`, or more
than 256 characters) refuses the request instead of mapping two different workspaces to the same tag.

## AWS side

1. **Create the OIDC provider** for the gateway's issuer. AWS needs `https`, no port, and a discovery document and JWKS
   it can fetch; thumbprints are optional for publicly trusted certificates.

    ```sh
    aws iam create-open-id-connect-provider \
      --url https://wag.example.com \
      --client-id-list sts.amazonaws.com
    ```

2. **Create the role** with a trust policy that conditions on **both** `aud` and `sub`:

    ```json
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/wag.example.com"},
        "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
        "Condition": {
          "StringEquals": {
            "wag.example.com:aud": "sts.amazonaws.com",
            "aws:RequestTag/wag_policy": "s3-readers"
          },
          "Bool": {"sts:RoleAuthorizedByIdp": "true"},
          "StringLike": {"wag.example.com:sub": "acme:wimse://identity.anthropic.com/issuers/iss_abc/agent/*"}
        }
      }]
    }
    ```

    - `sub` with `StringLike` admits a group of agents: all agents of a registration, as above, or one exact agent with
      `StringEquals`.
    - `aws:RequestTag/wag_policy` (with `session_tags: [policy]` and `sts:TagSession`) ties the role to one gateway
      policy. Without it, a role trusts the agent under every policy that names it.
    - The condition keys are `<issuer host and path>:aud` and `:sub`, for example `wag.example.com/gw:sub` if the issuer
      has a path.
    - Never trust on `aud` alone. Every per-agent JWT the gateway signs (Vault, Keycloak, GCP) shares the issuer, and
      the gateway refuses configurations where two backend types share an audience.

3. Set the role's maximum session duration to at least the policy's `token_ttl`.

## `output: web_identity_token`

The agent gets the web identity token itself and calls STS (for example with the AWS SDK's
`AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN`). The token lives at most 5 minutes. The role, duration and
session-name claims still bind it to the policy's role, its `token_ttl` and the agent's session name. Within those 5 minutes the agent, or anyone it hands the token to, may create more than
one session (STS doesn't enforce `jti`), so credentials can exist until up to `token_ttl` plus 5 minutes after
issuance. If that matters, use `output: credentials`. Session policies and policy ARNs can't be enforced this way (the agent would simply omit
them), so the gateway refuses `aws_session_policy` and `aws_policy_arns` on such a backend.

## Errors

| STS says | The agent gets |
| --- | --- |
| `AccessDenied`, `IDPRejectedClaim` (the trust policy refused this agent) | `invalid_grant`, administrator must act |
| `IDPCommunicationError`, throttling, 5xx | `temporarily_unavailable` |
| `InvalidIdentityToken`, `ExpiredTokenException`, `ValidationError`, `MalformedPolicyDocument`, `PackedPolicyTooLarge`, `RegionDisabledException` (the OIDC provider, audience, keys, clock, policy or region) | `server_error` |

`sts_endpoint` must be an AWS STS host (`sts.amazonaws.com`, `sts.<region>.amazonaws.com`, `sts-fips.…`,
`sts.<region>.api.aws`, China's `….amazonaws.com.cn`); any other host, even another AWS service, needs
`insecure_dev`, because every token sent there could be exchanged at the real STS.

## Testing it

[examples/aws](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/aws) runs the gateway against
[moto](https://github.com/getmoto/moto), an STS emulator. It shows the wire protocol, the credential format, the session
name and the web identity flow. **moto doesn't verify the web identity token or evaluate the trust policy**, so the
trust side above is covered by the backend's unit tests and by AWS's own documentation, not by the example.
