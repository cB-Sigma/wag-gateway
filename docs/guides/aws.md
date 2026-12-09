# AWS

Agents, and clients acting for people, get **temporary AWS credentials for an IAM role**. IAM trusts the gateway as an
OpenID Connect identity provider; for each request the gateway signs a short web identity token and calls STS
`AssumeRoleWithWebIdentity`, which needs no AWS credentials. No AWS key is stored anywhere. Reference, including every
claim and the trust-policy rules: [AWS backend](../backends/aws.md).

!!! note "What has been tested"
    The [aws example](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/aws) runs the gateway against
    **moto**, an STS emulator, in CI: the wire protocol, the credential format, session names and the web identity
    flow. **moto doesn't verify the web identity token or evaluate trust policies, `sts:SetSourceIdentity` or
    `sts:TagSession`.** The trust side below follows AWS's documentation and the backend's unit tests; check it
    against your account before relying on it.

## Configuration

```yaml
issuer: https://wag.example.com            # AWS needs https, no port, and must reach the discovery document
listen: ":8080"
max_token_ttl: 1h                          # STS sessions last at least 15 minutes

signing:
  key_file: /run/secrets/wag-signing-key.pem   # ES256 (wag-gateway keygen): STS doesn't accept EdDSA

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}

backends:
  - name: default
    type: jwt
  - name: aws
    type: aws
    config:
      region: eu-west-1
      role_arn: arn:aws:iam::123456789012:role/wag-agents        # agents' default; never used for people
      session_tags: [workspace, agent_id, policy, user, client]  # the roles must allow sts:TagSession

policies:
  - name: s3-readers
    issuer: acme
    match: {workspace: [wrkspc_data]}
    resources: [https://aws.example.com/s3-readers]   # an identifier for this grant of access
    backend: aws
    token_ttl: 15m                         # = DurationSeconds: 15m to 12h

  # People: their own role, always set on the policy.
  - name: people-s3
    identity_provider: corp
    match: {users: [alice], clients: [desk-agent]}
    resources: [https://aws.example.com/people-s3]
    backend: aws
    token_ttl: 1h
    params:
      aws_role_arn: arn:aws:iam::123456789012:role/people-s3

identity_providers:
  - name: corp
    issuer: https://acme.okta.com
    keys: {discovery: true}
clients:
  - client_id: desk-agent
    auth_method: client_secret_basic
    secret_file: /run/secrets/desk-agent
users:
  - name: alice
    links: [{identity_provider: corp, subject: 00u1a2b3c4d5e6f7}]
```

People and agents never share a role: the configuration check refuses a people policy whose role is a backend's
`role_arn` or an agents' policy's role. To narrow a role per policy, add `aws_session_policy` or `aws_policy_arns`
(see [the reference](../backends/aws.md)).

## Set up AWS

1. **The OIDC provider** for the gateway's issuer:

    ```sh
    aws iam create-open-id-connect-provider --url https://wag.example.com --client-id-list sts.amazonaws.com
    ```

2. **The agents' role** `wag-agents`, trusting `aud` **and** `sub`, plus the policy tag:

    ```json
    {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Effect": "Allow",
          "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/wag.example.com"},
          "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
          "Condition": {
            "StringEquals": {"wag.example.com:aud": "sts.amazonaws.com", "aws:RequestTag/wag_policy": "s3-readers"},
            "StringLike": {"wag.example.com:sub": "acme:*"},
            "Bool": {"sts:RoleAuthorizedByIdp": "true"}
          }
        },
        {"Effect": "Deny", "Principal": "*", "Action": "sts:SetSourceIdentity"}
      ]
    }
    ```

    The `Deny` keeps anyone from putting a person's name on an agent's session (see
    [Source identity](../backends/aws.md#source-identity)).

3. **The people's role** `people-s3`, trusting each person's subject `person@<identity provider>:<user>`, and allowing
   `sts:SetSourceIdentity` (the gateway always sends the user name as the session's **source identity**):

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
            "wag.example.com:sub": ["person@corp:alice"],
            "aws:RequestTag/wag_client": "desk-agent",
            "sts:SourceIdentity": "alice"
          },
          "Bool": {"sts:RoleAuthorizedByIdp": "true"}
        }
      }]
    }
    ```

4. Give each role its permissions, and a maximum session duration of at least the policy's `token_ttl`.

Never trust on `aud` alone: the same OIDC provider signs agents' and people's tokens. CloudTrail records the session
as `<registration>@<agent_id>.<hash>` for agents and `<user>+<client>.<hash>` for people, with `sourceIdentity` set to
the user for every action of a person's session.

## Test it

With a [stand-in issuer](index.md#stand-in-issuer) registered as `acme` on a staging gateway:

```sh
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_data -claim agent_id=agent_1 |
  wag redeem -resource https://aws.example.com/s3-readers https://wag.example.com/token
```

**Success:**

```
HTTP 200
{
  "access_token": "IQoJb3JpZ2luX2VjE... (… bytes)",
  "aws_credentials": {"AccessKeyId": "ASIA...", "Expiration": "...", "SecretAccessKey": "(hidden; use -json or -aws-credential-process)", "SessionToken": "(hidden)", "Version": 1},
  "aws_role_arn": "arn:aws:iam::123456789012:role/wag-agents",
  "expires_in": 900,
  "issued_token_type": "urn:wag-gateway:token-type:aws-credentials",
  "token_type": "N_A"
}
```

`aws_credentials` is the AWS `credential_process` format, so the AWS CLI and SDKs can use the gateway directly:

```ini
# ~/.aws/config of the agent's runtime
[profile agent]
credential_process = sh -c 'get-grant | wag redeem -aws-credential-process -resource https://aws.example.com/s3-readers https://wag.example.com/token'
```

(`get-grant` stands for however the platform hands the agent a fresh grant.) Then
`aws sts get-caller-identity --profile agent` shows `assumed-role/wag-agents/acme@agent_1.<hash>`.

For a person, redeem an ID-JAG for `https://aws.example.com/people-s3` as in
[ID-JAG with Okta](idjag-okta.md#test-it); the caller identity is `assumed-role/people-s3/alice+desk-agent.<hash>`.

**Failure:**

| Answer | Cause |
| --- | --- |
| `invalid_grant`, "the downstream identity system refused this agent" (people: "...refused the token request") | STS `AccessDenied` / `IDPRejectedClaim`: the trust policy didn't admit this `sub`, tag or source identity |
| `server_error` | STS `InvalidIdentityToken` (the OIDC provider, its audience or keys), `ExpiredTokenException` (clocks), `ValidationError`, `MalformedPolicyDocument`, `PackedPolicyTooLarge`, `RegionDisabledException`; the gateway's log has STS's code |
| `temporarily_unavailable` (503) | STS throttling, `IDPCommunicationError` (AWS couldn't reach the gateway's keys) or a 5xx |

The [aws example](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/aws) (moto) also shows
`output: web_identity_token`, where the agent calls STS itself.
