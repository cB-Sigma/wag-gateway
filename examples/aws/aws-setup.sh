#!/usr/bin/env bash
# Registers the gateway as an IAM OIDC provider and creates the roles agents
# and people assume, in the moto emulator (dummy credentials; moto accepts any). Against
# real AWS you would run the same two calls with the AWS CLI (see README.md).
set -euo pipefail
cd "$(dirname "$0")"
IAM=(curl -sf --aws-sigv4 "aws:amz:us-east-1:iam" --user "testing:testing" http://localhost:5000/)
"${IAM[@]}" --data-urlencode Action=CreateOpenIDConnectProvider --data-urlencode Version=2010-05-08 \
  --data-urlencode Url=https://wag.example.com --data-urlencode ClientIDList.member.1=sts.amazonaws.com >/dev/null || true
"${IAM[@]}" --data-urlencode Action=CreateRole --data-urlencode Version=2010-05-08 \
  --data-urlencode RoleName=wag-agents --data-urlencode AssumeRolePolicyDocument@trust-policy.json >/dev/null || true
"${IAM[@]}" --data-urlencode Action=CreateRole --data-urlencode Version=2010-05-08 \
  --data-urlencode RoleName=wag-agents-sdk --data-urlencode AssumeRolePolicyDocument@trust-policy-sdk.json >/dev/null || true
"${IAM[@]}" --data-urlencode Action=CreateRole --data-urlencode Version=2010-05-08 \
  --data-urlencode RoleName=wag-people --data-urlencode AssumeRolePolicyDocument@trust-policy-people.json >/dev/null || true
echo "aws configured"
