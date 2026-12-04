#!/usr/bin/env bash
# Read-only Azure Key Vault cryptographic metadata inventory script.
# Executed locally by the client's own cloud team; outputs metadata-only JSON.

set -euo pipefail

VAULT_NAME="${AZURE_KEY_VAULT:-${1:-}}"
OUT_FILE="${2:-azure-crypto-inventory.json}"

command -v az >/dev/null 2>&1 || { echo "az CLI not found" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq not found" >&2; exit 1; }
[ -n "${VAULT_NAME}" ] || { echo "Usage: AZURE_KEY_VAULT=<vault> $0 [out.json]" >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

az keyvault key list --vault-name "${VAULT_NAME}" --output json \
  | jq '[.[] | {key_id: .kid, kty: .kty, enabled: .attributes.enabled, expires: .attributes.exp}]' \
  > "${TMP_DIR}/keys.json"

az keyvault certificate list --vault-name "${VAULT_NAME}" --output json \
  | jq '[.[] | {id: .id, enabled: .attributes.enabled, expires: .attributes.exp}]' \
  > "${TMP_DIR}/certs.json"

jq -n \
  --arg provider "azure" \
  --arg region "${VAULT_NAME}" \
  --arg generated_at "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
  --slurpfile kms "${TMP_DIR}/keys.json" \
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
