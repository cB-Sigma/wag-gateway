#!/usr/bin/env bash
# Runs the example end to end and checks each step. Stack must be up.
# STS here is moto, an emulator: it does not verify the web identity token or
# the trust policy. See README.md for what this shows and what it doesn't.
set -euo pipefail
cd "$(dirname "$0")"
. ../common/agent-env.sh
wait_for "the gateway" curl -sf $GATEWAY/healthz
wait_for "moto" curl -sf http://localhost:5000/moto-api/
./aws-setup.sh

echo "== exchange a grant for temporary AWS credentials"
mint_grant && get_token https://aws.example.test/s3-read
expect '.status == 200 and .body.issued_token_type == "urn:wag-gateway:token-type:aws-credentials"' "got AWS credentials"
expect '.body.aws_credentials.Version == 1 and (.body.aws_credentials.AccessKeyId | startswith("ASIA"))' "credential_process format"
expect '.body.expires_in <= 900' "lifetime within the policy (15m)"

echo "== they are a session of the role, named after the agent"
C=$(jq '.body.aws_credentials' .last.json)
curl -s --aws-sigv4 "aws:amz:us-east-1:sts" --user "$(jq -r .AccessKeyId <<<"$C"):$(jq -r .SecretAccessKey <<<"$C")" \
  -H "x-amz-security-token: $(jq -r .SessionToken <<<"$C")" -d Action=GetCallerIdentity -d Version=2011-06-15 \
  http://localhost:5000/ | grep -o '<Arn>[^<]*</Arn>' | tee .arn
grep -q 'assumed-role/wag-agents/demo@agent_011demo' .arn && echo "ok: assumed-role/wag-agents/demo@agent_011demo"
rm -f .arn

echo "== as an AWS credential_process"
mint_grant
wag redeem -aws-credential-process -resource https://aws.example.test/s3-read $GATEWAY/token < grant.jwt |
  jq '{Version, AccessKeyId, Expiration}'

echo "== or just the web identity token, for the AWS SDK's own web identity flow"
mint_grant && get_token https://aws.example.test/web-identity
expect '.body.issued_token_type == "urn:ietf:params:oauth:token-type:jwt" and .body.expires_in <= 300' "web identity token"
claims '{iss, sub, aud, exp, wag_workspace}'
code=$(curl -s -o /dev/null -w '%{http_code}' -d Action=AssumeRoleWithWebIdentity -d Version=2011-06-15 \
  --data-urlencode RoleArn=arn:aws:iam::123456789012:role/wag-agents-sdk \
  --data-urlencode RoleSessionName="$(claims '."https://aws.amazon.com/role_session_name"' | tr -d '"')" \
  --data-urlencode WebIdentityToken@token.txt http://localhost:5000/)
echo "STS (moto) HTTP $code"; [ "$code" = 200 ] && echo "ok: the agent assumed the role itself"

echo "== a person, through a client, gets credentials for the people's role (ID-JAG)"
wag mint -seed corp -typ oauth-id-jag+jwt -iss https://idp.example.com -sub 00u-alice -aud "$GATEWAY" -aud-array=false \
  -lifetime 2m -claim client_id=desk-agent -claim resource=https://aws.example.test/people > idjag.jwt
# The client secret goes to curl as a config file on stdin, never in argv.
code=$(printf 'user = "desk-agent:%s"\n' "$(cat ../common/client-secret)" | curl -s -K - -o .body.json -w '%{http_code}' \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer --data-urlencode "assertion=$(cat idjag.jwt)" \
  --data-urlencode resource=https://aws.example.test/people $GATEWAY/token)
jq -n --argjson status "$code" --slurpfile body .body.json '{status: $status, body: $body[0]}' > .last.json
rm -f .body.json idjag.jwt
expect '.status == 200 and .body.aws_role_arn == "arn:aws:iam::123456789012:role/wag-people"' "the person got the people's role, not role_arn"
C=$(jq '.body.aws_credentials' .last.json)
curl -s --aws-sigv4 "aws:amz:us-east-1:sts" --user "$(jq -r .AccessKeyId <<<"$C"):$(jq -r .SecretAccessKey <<<"$C")" \
  -H "x-amz-security-token: $(jq -r .SessionToken <<<"$C")" -d Action=GetCallerIdentity -d Version=2011-06-15 \
  http://localhost:5000/ | grep -o '<Arn>[^<]*</Arn>' | tee .arn
grep -q 'assumed-role/wag-people/alice+desk-agent\.' .arn && echo "ok: assumed-role/wag-people/alice+desk-agent.<hash>"
rm -f .arn

echo "== a replayed grant gets nothing"
get_token https://aws.example.test/web-identity
expect '.status == 400 and .body.error == "invalid_grant"' "replay refused"
echo PASS
