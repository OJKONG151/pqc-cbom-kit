#!/usr/bin/env bash
# Read-only GCP cryptographic asset inventory script (Cloud KMS + Certificate Manager).
# Executed locally by the client's own cloud team; outputs metadata-only JSON.

set -euo pipefail

PROJECT_ID="${GCP_PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}"
LOCATION="${GCP_LOCATION:-global}"
OUT_FILE="${1:-gcp-crypto-inventory.json}"

command -v gcloud >/dev/null 2>&1 || { echo "gcloud CLI not found" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq not found" >&2; exit 1; }
[ -n "${PROJECT_ID}" ] || { echo "Set GCP_PROJECT or configure gcloud default project" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[]" > "${TMP_DIR}/kms_keys.json"
for RING in $(gcloud kms keyrings list --project="${PROJECT_ID}" --location="${LOCATION}" --format="value(name)" 2>/dev/null || true); do
  RING_SHORT="${RING##*/}"
  gcloud kms keys list --project="${PROJECT_ID}" --location="${LOCATION}" --keyring="${RING_SHORT}" --format=json \
    | jq '[.[] | {
        key_id: .name,
        purpose: .purpose,
        algorithm: .primary.algorithm,
        protection_level: .primary.protectionLevel,
        state: .primary.state
      }]' > "${TMP_DIR}/ring_keys.json"
  jq -s '.[0] + .[1]' "${TMP_DIR}/kms_keys.json" "${TMP_DIR}/ring_keys.json" > "${TMP_DIR}/kms_next.json"
  mv "${TMP_DIR}/kms_next.json" "${TMP_DIR}/kms_keys.json"
done

gcloud certificate-manager certificates list --project="${PROJECT_ID}" --location="${LOCATION}" --format=json 2>/dev/null \
  | jq '[.[] | {name: .name, san_dnsnames: .sanDnsnames, expire_time: .expireTime}]' \
  > "${TMP_DIR}/certs.json" || echo "[]" > "${TMP_DIR}/certs.json"

jq -n \
  --arg provider "gcp" \
  --arg region "${LOCATION}" \
  --arg generated_at "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
  --slurpfile kms "${TMP_DIR}/kms_keys.json" \
  --slurpfile certs "${TMP_DIR}/certs.json" \
  '{
    provider: $provider,
    region: $region,
    generated_at: $generated_at,
    kms_keys: $kms[0],
    certificates: $certs[0],
    tls_policies: []
  }' > "${OUT_FILE}"

echo "Wrote ${OUT_FILE}" >&2
