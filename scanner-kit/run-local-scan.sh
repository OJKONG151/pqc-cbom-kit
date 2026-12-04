#!/usr/bin/env bash
# Zero-egress local scanner entrypoint.
# Expected mounts:
#   -v /path/to/target-repo:/target:ro
#   -v /path/to/output-dir:/out:rw
# Recommended flags:
#   docker run --rm --network=none -v "$REPO:/target:ro" -v "$OUT:/out:rw" pqc-cbom-scanner

set -euo pipefail

TARGET_DIR="${TARGET_DIR:-/target}"
OUT_DIR="${OUT_DIR:-/out}"
RULES_DIR="${RULES_DIR:-/opt/pqc-cbom-kit/rules/semgrep}"
REDACT_PATHS="${REDACT_PATHS:-true}"
SCHEMA_VERSION="${SCHEMA_VERSION:-1.6}"
PROJECT_NAME="${PROJECT_NAME:-client-app}"

mkdir -p "${OUT_DIR}/raw"

echo "[1/5] Running Semgrep polyglot cryptography rules (offline)..."
if command -v semgrep >/dev/null 2>&1; then
  if ! SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 semgrep scan \
    --config "${RULES_DIR}" \
    --json \
    --no-git-ignore \
    --metrics=off \
    --output "${OUT_DIR}/raw/semgrep.json" \
    "${TARGET_DIR}"; then
    echo "  [error] semgrep exited non-zero; check raw output." >&2
  fi
else
  echo "  [warn] semgrep not found; skipping."
fi

echo "[2/5] Running OWASP cdxgen BOM generation (offline)..."
if command -v cdxgen >/dev/null 2>&1; then
  (
    unset GPG_KEY
    CDXGEN_SKIP_NETWORK=true cdxgen \
      --spec-version "${SCHEMA_VERSION}" \
      --output "${OUT_DIR}/raw/cdxgen.json" \
      "${TARGET_DIR}"
  ) || echo "  [warn] cdxgen exited non-zero." >&2
else
  echo "  [warn] cdxgen not found; skipping."
fi

echo "[3/5] Running cbomkit-theia filesystem scan (if installed)..."
if command -v cbomkit-theia >/dev/null 2>&1; then
  cbomkit-theia dir "${TARGET_DIR}" --output "${OUT_DIR}/raw/theia-cbom.json" || true
else
  echo "  [info] cbomkit-theia not installed in image; skipping."
fi

echo "[4/5] Normalizing into unified CycloneDX ${SCHEMA_VERSION} CBOM..."
NORMALIZE_ARGS=(
  --project-name "${PROJECT_NAME}"
  --schema-version "${SCHEMA_VERSION}"
  --output "${OUT_DIR}/cbom-raw.json"
)
[ -f "${OUT_DIR}/raw/semgrep.json" ] && NORMALIZE_ARGS+=(--semgrep "${OUT_DIR}/raw/semgrep.json")
[ -f "${OUT_DIR}/raw/cdxgen.json" ] && NORMALIZE_ARGS+=(--cdxgen "${OUT_DIR}/raw/cdxgen.json")
[ -f "${OUT_DIR}/raw/theia-cbom.json" ] && NORMALIZE_ARGS+=(--cbomkit "${OUT_DIR}/raw/theia-cbom.json")

python3 -m pqc_cbom normalize "${NORMALIZE_ARGS[@]}"

echo "[5/5] Sanitizing secrets, PEM blobs, and sensitive paths before export..."
SANITIZE_ARGS=(
  --input "${OUT_DIR}/cbom-raw.json"
  --output "${OUT_DIR}/cbom-sanitized.json"
)
if [ "${REDACT_PATHS}" = "true" ]; then
  SANITIZE_ARGS+=(--redact-paths)
fi

python3 -m pqc_cbom sanitize "${SANITIZE_ARGS[@]}"

# Remove unsanitized intermediate raw artifacts if client prefers clean export-only dir
echo "Done. Send ONLY '${OUT_DIR}/cbom-sanitized.json' back to the audit team."
