#!/usr/bin/env bash
# Read-only AWS cryptographic asset inventory script.
# Executed locally by the client's own cloud/DevOps engineer.
# Collects ONLY metadata (no secret key material or plaintext values).
#
# Required IAM permissions (ReadOnly):
#   acm:ListCertificates, acm:DescribeCertificate
#   kms:ListKeys, kms:DescribeKey
#   apigateway:GetDomainNames
#   apigatewayv2:GetDomainNames

set -euo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
OUT_FILE="${1:-aws-crypto-inventory.json}"

command -v aws >/dev/null 2>&1 || { echo "aws CLI not found" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq not found" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[1/3] Listing ACM certificates in ${REGION}..." >&2
aws acm list-certificates --region "${REGION}" --output json > "${TMP_DIR}/acm_list.json"
echo "[]" > "${TMP_DIR}/acm_details.json"

for ARN in $(jq -r '.CertificateSummaryList[].CertificateArn' "${TMP_DIR}/acm_list.json"); do
  aws acm describe-certificate --region "${REGION}" --certificate-arn "${ARN}" --output json \
    | jq '{
        arn: .Certificate.CertificateArn,
        domain: .Certificate.DomainName,
        key_algorithm: .Certificate.KeyAlgorithm,
        status: .Certificate.Status,
        type: .Certificate.Type,
        not_before: .Certificate.NotBefore,
        not_after: .Certificate.NotAfter,
        in_use_by_count: (.Certificate.InUseBy | length)
      }' > "${TMP_DIR}/cert_one.json"
  jq -s '.[0] + [.[1]]' "${TMP_DIR}/acm_details.json" "${TMP_DIR}/cert_one.json" > "${TMP_DIR}/acm_next.json"
  mv "${TMP_DIR}/acm_next.json" "${TMP_DIR}/acm_details.json"
done

echo "[2/3] Listing KMS key specs in ${REGION}..." >&2
aws kms list-keys --region "${REGION}" --output json > "${TMP_DIR}/kms_list.json"
echo "[]" > "${TMP_DIR}/kms_details.json"

for KEY_ID in $(jq -r '.Keys[].KeyId' "${TMP_DIR}/kms_list.json"); do
  aws kms describe-key --region "${REGION}" --key-id "${KEY_ID}" --output json \
    | jq '{
        key_id: .KeyMetadata.KeyId,
        key_manager: .KeyMetadata.KeyManager,
        key_spec: (.KeyMetadata.KeySpec // .KeyMetadata.CustomerMasterKeySpec),
        key_usage: .KeyMetadata.KeyUsage,
        key_state: .KeyMetadata.KeyState,
        origin: .KeyMetadata.Origin
      }' > "${TMP_DIR}/kms_one.json"
  jq -s '.[0] + [.[1]]' "${TMP_DIR}/kms_details.json" "${TMP_DIR}/kms_one.json" > "${TMP_DIR}/kms_next.json"
  mv "${TMP_DIR}/kms_next.json" "${TMP_DIR}/kms_details.json"
done

echo "[3/3] Listing API Gateway TLS security policies in ${REGION}..." >&2
aws apigatewayv2 get-domain-names --region "${REGION}" --output json 2>/dev/null \
  | jq '[.Items[]? | {domain: .DomainName, security_policies: [.DomainNameConfigurations[]?.SecurityPolicy]}]' \
  > "${TMP_DIR}/apigw.json" || echo "[]" > "${TMP_DIR}/apigw.json"

jq -n \
  --arg provider "aws" \
  --arg region "${REGION}" \
  --arg generated_at "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
  --slurpfile acm "${TMP_DIR}/acm_details.json" \
  --slurpfile kms "${TMP_DIR}/kms_details.json" \
  --slurpfile apigw "${TMP_DIR}/apigw.json" \
  '{
    provider: $provider,
    region: $region,
    generated_at: $generated_at,
    certificates: $acm[0],
    kms_keys: $kms[0],
    tls_policies: $apigw[0]
  }' > "${OUT_FILE}"

echo "Wrote ${OUT_FILE}" >&2
