# AWS

The `aws` backend gives an admitted agent **temporary AWS credentials for an IAM role**. AWS IAM trusts the gateway as
an OpenID Connect identity provider, the same way it trusts GitHub Actions or EKS. For each request the gateway signs a
short web identity token for the agent and calls STS `AssumeRoleWithWebIdentity`. That call needs no AWS credentials,
so **no AWS key is stored anywhere**.

```yaml
# fragment: add to a complete configuration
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
      # session_tags: [workspace, agent_id, policy]   # people: user, client, identity_provider, policy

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
| `https://aws.amazon.com/tags` | with `session_tags`: principal tags `wag_workspace`, `wag_agent_id`, `wag_registration`, `wag_tenant`, `wag_policy` (people: [below](#for-people-id-jag)) |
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

## For people (ID-JAG)

The backend also serves policies for people ([People (ID-JAG)](../guides/id-jag.md)): a client acting for a person
gets temporary credentials for a role, and the session names the person and the client.

```yaml
# fragment: add to a complete configuration
backends:
  - name: aws
    type: aws
    config:
      region: eu-west-1
      role_arn: arn:aws:iam::123456789012:role/wag-agents        # agents only: never used for people
      session_tags: [user, client, policy]                        # optional; the role must allow sts:TagSession

policies:
  - name: people-s3
    identity_provider: corp
    match: {users: [alice, bob], clients: [desk-agent]}
    resources: [https://aws.example.com/people-s3]
    backend: aws
    token_ttl: 1h                               # 15m to 12h, as for agents
    params:
      aws_role_arn: arn:aws:iam::123456789012:role/people-s3     # required for people
```

A policy for people must set its own `params.aws_role_arn`. It never falls back to the backend's `role_arn`, and the
configuration check refuses a policy for people without it. People and agents never share a role: the configuration
check also refuses a policy for people whose role (compared case-insensitively) is any `aws` backend's `role_arn` or
the role of a policy for agents. `aws_session_policy` and `aws_policy_arns` work as for
agents. Lifetimes are bounded the same way: `DurationSeconds` and the `session_duration` claim are the policy's
`token_ttl`, which must be between 15 minutes and 12 hours, and the role's maximum session duration must allow it.

### The person's web identity token

| Claim | Value |
| --- | --- |
| `sub` | `person@<identity provider>:<user>`, e.g. `person@corp:alice` |
| `subject_type` | `person` (agents' tokens have no `subject_type`) |
| `client_id`, `act.sub` | the client acting for the person (RFC 8693 `act`) |
| `https://aws.amazon.com/source_identity` | the user name: the session's [source identity](#source-identity) |
| `https://aws.amazon.com/roles`, `…/session_duration`, `…/role_session_name` | as for agents: the policy's role, its `token_ttl`, the session name below |
| `https://aws.amazon.com/tags` | with `session_tags`: `wag_user`, `wag_client`, `wag_identity_provider`, `wag_policy` |
| `idjag_*` | the identity provider, the person's issuer, subject and tenant there, the user, the policy and the resource; when the person was linked by email, `idjag_email_link` (an HMAC keyed by `pseudonym_key_file`, never the address) |

`iss` and `aud` are the agents' (the same OIDC provider). The `person@` prefix keeps people apart from agents: an
agent's subject is `<registration>:<agent sub>`, and `@` never appears in a registration, identity provider or user
name. A trust policy written for agents (`acme:*`) therefore never admits a person, and one written
for people never admits an agent. Never write `"*"` as the subject condition of a role.

**A trust policy that conditions only on `aud` (and tags) now admits people as well as agents**, because the same OIDC
provider signs both. Every role that trusts the gateway needs a `sub` condition: `<registration>:…` for agents,
`person@<identity provider>:…` for people.

CloudTrail records the token's `sub` in the `AssumeRoleWithWebIdentity` event. AWS recommends keeping personal data out
of it; here it holds the local user name, which you choose in `users`.

`RoleSessionName` is `<user>+<client>.<hash>`, at most 64 characters:

- the user name, shortened to 24 characters;
- the client ID without `https://` or `http://`, with every character outside `[A-Za-z0-9_-]` (including `.`) replaced
  by `-`, shortened to 21 characters (left out if nothing remains), so the only `.` after the `+` is the one before the
  hash;
- a hash of the person's subject and the full client ID, so two people, or one person through two clients, never share
  a session name however the parts are shortened.

For example `alice+desk-agent.7d50cc202c698798`, or `alice+client-example-com-ap.…` for the client
`https://client.example.com/app.json`. The `+` (never in a registration name) tells people's sessions from agents'
(`<registration>@…`) in CloudTrail and in `aws:userid`.

**The session name is for display and CloudTrail, not for IAM conditions.** Its parts are shortened and rewritten, so
different clients can share a prefix (`desk-agent-aaaaaaaaaa…` and `desk-agent-aaaaaaaaaaX…`). Condition on `sub` and on
the `wag_client` tag (`aws:RequestTag/wag_client` in the trust policy, `aws:PrincipalTag/wag_client` afterwards)
instead of `sts:RoleSessionName` or `aws:userid`.

### Source identity

The token always carries `https://aws.amazon.com/source_identity` = the user name. **A one-character user name gets a
`+` appended** (user `a` has source identity `a+`), since STS needs at least two characters; write `a+` in
`sts:SourceIdentity` conditions for such a user. AWS records it as `sourceIdentity` in CloudTrail for every action of
the session. Things to know (see AWS's
[Monitor and control actions taken with assumed roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html)):

- **The role's trust policy must allow `sts:SetSourceIdentity`**, or STS refuses the request and the client gets
  `invalid_grant`. AWS's documentation says this applies to all roles connected to an identity provider that passes a
  source identity; the gateway sends one only for people, so roles used only by agents need no change.
- **Once set, it can't change**: it persists into role chaining. A session chained from the person's session keeps the
  person's source identity, and the chained role's trust policy (and the first role's permissions) must allow
  `sts:SetSourceIdentity` too.
- It is the local user name, not the identity provider's subject; condition on it with `sts:SourceIdentity` (when the
  session is created) or `aws:SourceIdentity` (afterwards).
- CloudTrail doesn't capture it when an AWS service acts on the session's behalf.
- **It is for audit, not authorization, unless you lock it down.** Any principal allowed to `sts:AssumeRole` into a role
  whose trust policy allows `sts:SetSourceIdentity` can set any source identity, `alice` included, on a session that
  has none yet. `aws:SourceIdentity` and `sts:SourceIdentity` only identify the person if every trust policy in your
  accounts that allows `sts:SetSourceIdentity` also constrains `sts:SourceIdentity` (an SCP can enforce that). Agents'
  roles should explicitly deny it, in their trust policies (so no one sets a person's name on an agent's role) and in
  their permissions policies (so an agent's session can't chain into another role with a name of its choosing):

    ```json
    {"Effect": "Deny", "Principal": "*", "Action": "sts:SetSourceIdentity"}
    ```

    (a trust policy statement; in a permissions policy, drop `Principal` and add `"Resource": "*"`). Authorize people
    on `sub` and session tags in the trust policy instead.

### Trust policy for people

Condition on `aud`, on `sub` per person (`StringEquals`) or per group (`StringLike` on an identity provider's
people, or a list), and allow `sts:SetSourceIdentity` (and `sts:TagSession` with `session_tags`). With a one-character
user name, remember its source identity has a trailing `+`.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/wag.example.com"},
    "Action": ["sts:AssumeRoleWithWebIdentity", "sts:SetSourceIdentity", "sts:TagSession"],
    "Condition": {
      "StringEquals": {
        "wag.example.com:aud": "sts.amazonaws.com",
        "wag.example.com:sub": ["person@corp:alice", "person@corp:bob"],
        "aws:RequestTag/wag_policy": "people-s3",
        "aws:RequestTag/wag_client": "desk-agent"
      },
      "Bool": {"sts:RoleAuthorizedByIdp": "true"}
    }
  }]
}
```

- `"StringLike": {"wag.example.com:sub": "person@corp:*"}` admits every linked person of identity provider `corp`.
  Keep the `:` in the pattern: `person@corp*` would also match an identity provider named `corp2`.
  The gateway's policy (`match.users`, `match.clients`) still decides who gets a token; the trust policy is the AWS-side
  bound.
- Groups: the gateway has no group claim. List the people, or give each group its own gateway policy and role.
- `aws:RequestTag/wag_client` (with `session_tags: [client]`) limits the clients that may act for people with this
  role; `sts:SourceIdentity` can restrict the user names as well.
- People have their own roles (the configuration check refuses a role shared with agents). Several policies for people
  may share a role; the session policy check above applies to them too.

Session tags are opt-in: without `session_tags` the token carries none, and the role needs no `sts:TagSession`.
Agent-only names (`workspace`, `agent_id`, `registration`, `tenant`) are left out of people's sessions, and
people-only names (`user`, `client`, `identity_provider`) out of agents'. As for agents, a value AWS can't carry (a
client ID with `?`, say) refuses the request rather than being rewritten.

The gateway logs each issuance with the user and the client (`person alice via client desk-agent`), never the
credentials.

### Consider IAM Identity Center first

For people who need AWS access themselves (the console, the CLI, their own permission sets), AWS IAM Identity Center
is usually the better tool: it federates your identity provider directly, with MFA, SCIM provisioning, permission sets
and its own audit. This backend fits a narrower case: a client (an agent or a tool) acting for a person, under a
gateway policy, with short-lived credentials that record both the person and the client.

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
trust side above is covered by the backend's unit tests and by AWS's own documentation, not by the example. The
same holds for people: the example shows a person's session (`assumed-role/wag-people/alice+desk-agent.<hash>`), and
the gateway's tests check the token it sends (`sub`, source identity, session name, tags) to a recording STS. Neither
they nor moto evaluate a trust policy, `sts:SetSourceIdentity` or `sts:TagSession`.
