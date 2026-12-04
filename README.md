# pqc-cbom-kit

**Zero-egress Post-Quantum Cryptography (PQC) discovery, CycloneDX 1.6/1.7 CBOM normalizer, pre-export sanitizer, Harvest-Now-Decrypt-Later (HNDL) risk scorer, and quarterly diff engine.**

Designed for transparent, client-built execution with `--network=none` so source code, credentials, and raw key material never leave the client environment.

## Repository Layout

- `scanner-kit/`: Auditable `Dockerfile`, `pin-upstreams.sh`, and offline `run-local-scan.sh` entrypoint.
- `rules/semgrep/`: Polyglot cryptography Semgrep rules covering **JavaScript/TypeScript**, **Ruby**, **Python**, and **Go** (including weak hashes/ciphers, JWT asymmetric signing, WebCrypto, and Node `crypto`).
- `scripts/tls_pqc_probe.py`: Standalone OpenSSL probe checking TLS 1.3 hybrid PQC KEM groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, etc.), **March 15, 2027 100-day certificate cap** exposure, and **CDN-to-origin PQC gaps** (`--origin-ip`).
- `scripts/cloud/`: Read-only AWS, GCP, and Azure KMS/certificate/TLS-policy inventory scripts run locally by the client's cloud team.
- `src/pqc_cbom/`: Zero-dependency Python 3.11+ package (`normalize`, `sanitize`, `score`, `diff`, `report`).
- `docs/INTAKE_FORM.md`: 10-question Data Shelf-Life & Origin-IP technical intake form.
- `docs/SAMPLE_REPORT.md`, `docs/SAMPLE_REPORT.tex`, & `docs/SampleReport.pdf`: Anonymized sample PQC & CBOM Audit Report (Markdown, Overleaf-ready LaTeX, and compiled PDF) generated from OWASP Juice Shop + a live TLS 1.3 hybrid probe.

## Quick Start (Local Development & Testing)

```bash
# 1. Run the automated test suite (zero third-party runtime dependencies)
python3 -m unittest discover -s tests -v

# 2. Probe an endpoint for PQC hybrid TLS and 100-day certificate readiness
python3 scripts/tls_pqc_probe.py --target cloudflare.com --out out/tls.json

# 3. Normalize + sanitize + score + render white-label report from sample fixtures
PYTHONPATH=src python3 -m pqc_cbom normalize \
  --project-name "Demo-Fintech-API" \
  --semgrep examples/sample-semgrep.json \
  --cdxgen examples/sample-cdxgen.json \
  --tls examples/sample-tls.json \
  --cloud examples/sample-aws.json \
  --output /tmp/cbom-raw.json

PYTHONPATH=src python3 -m pqc_cbom sanitize --input /tmp/cbom-raw.json --redact-paths --output /tmp/cbom-clean.json
PYTHONPATH=src python3 -m pqc_cbom report --input /tmp/cbom-clean.json --profile fintech --output /tmp/report.md
```

## Client Zero-Egress Container Usage

1. Run `./scanner-kit/pin-upstreams.sh` to resolve exact SHA-256 digests and commit SHAs.
2. Hand the `scanner-kit/` + `rules/` + `src/` repo to the client so their SecOps team can inspect every line and build locally:
   ```bash
   docker build -t pqc-cbom-scanner -f scanner-kit/Dockerfile .
   docker run --rm --network=none \
     -e PROJECT_NAME="client-core-api" \
     -e REDACT_PATHS="true" \
     -v /path/to/repo:/target:ro \
     -v /path/to/out:/out:rw \
     pqc-cbom-scanner
   ```
3. The client returns **only** `/out/cbom-sanitized.json` (plus read-only cloud metadata JSON if applicable).
