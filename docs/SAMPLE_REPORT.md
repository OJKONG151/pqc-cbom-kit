<!--
  Generated directly by pqc-cbom-kit from an offline (--network=none) scan of
  OWASP Juice Shop paired with a live OpenSSL 4.1.0 TLS 1.3 hybrid probe.
  Replace "[Partner Security Advisory]" with the vCISO/RPO partner's brand.
-->

# PQC Readiness & Cryptographic Inventory Report — Sample-SaaS-App
**Prepared by:** [Partner Security Advisory]  
**CBOM Standard:** CycloneDX 1.6  
**Snapshot Timestamp:** `2026-12-03T23:51:54.197491+00:00`  
**Assumed Data Shelf-Life:** `long`  

---

## 1. Executive Summary

| Risk Tier | Count | Interpretation |
| :--- | ---: | :--- |
| **Critical** | 3 | Classically broken primitives or high-exposure HNDL/origin-gap findings — fix first. |
| **High** | 1 | Quantum-vulnerable RSA/ECC protecting external TLS, cloud PKI, or long-lived data. |
| **Medium** | 2 | Third-party crypto libraries needing vendor checks, or >100-day TLS cert automation gaps. |
| **Low** | 0 | Lower-exposure asymmetric usage; include in scheduled crypto-agility roadmap. |
| **Safe** | 2 | Quantum-resistant primitives (AES-256, SHA-256+, ML-KEM/ML-DSA) — no action needed. |

### Applicable Compliance Alignment: Fintech & SaaS Cryptographic Posture (PCI DSS v4.0.1 & PQC Readiness)
- **PCI DSS v4.0.1 Req. 12.3.3 & 4.2.1.1:** Formal inventory of cipher suites, protocols, keys, and certificates with annual review and remediation planning.
- **CA/B Forum 100-Day TLS Cap (March 15, 2027):** Public TLS certificate validity shrinks to 100 days, requiring ACME/CLM automation.
- **NIST IR 8547 & FIPS 203/204/205:** Roadmap for migrating RSA/ECC key exchange and signatures to ML-KEM and ML-DSA.
- **EU DORA (where applicable):** ICT cryptographic asset visibility and third-party dependency risk governance.

## 2. Priority Remediation Matrix (Critical & High)

| Tier | Score | Asset | Surface | Flags | Recommended Target |
| :--- | ---: | :--- | :--- | :--- | :--- |
| **Critical** | 95 | `MD5` | source-code | - | SHA-256 or SHA-384 |
| **Critical** | 95 | `SHA-1` | source-code | - | SHA-256 or SHA-384 |
| **Critical** | 90 | `RSA-PKCS1-SHA256` | source-code | - | ML-DSA (future JOSE/COSE PQC) |
| **High** | 72 | `X.509 (id-ecPublicKey (prime256v1)-256) @ edge.sample-saas.example:443 [public_edge]` | external-tls | - | ML-DSA / ML-KEM |

## 3. Third-Party Crypto Library & Supplier Exposure

| Package / Component | Action Required |
| :--- | :--- |
| `crypto-js` | JavaScript symmetric/hash library |
| `jsonwebtoken` | JWT signing/verification (audit RS256/ES256 usage) |

## 4. Confirmed Quantum-Safe Baseline (No Action Needed)

- `SHA-256` (source-code) — Quantum-resistant primitive or hybrid PQC group active.
- `TLSv1.3 (X25519MLKEM768) @ edge.sample-saas.example:443 [public_edge]` (external-tls) — Quantum-resistant primitive or hybrid PQC group active.

## 5. Detailed Evidence Appendix

- **[Critical | 95] `MD5`**: Classically broken/deprecated primitive (MD5/SHA-1/3DES/RC4/TLS<1.2/RSA<2048); immediate remediation required independent of quantum timelines. *(Locations: `redacted://08fe6cbf13e6.ts:41, redacted://ace58f8e4879.mjs:122`)*
- **[Critical | 95] `SHA-1`**: Classically broken/deprecated primitive (MD5/SHA-1/3DES/RC4/TLS<1.2/RSA<2048); immediate remediation required independent of quantum timelines. *(Locations: `redacted://8e6d3f30511c.ts:83`)*
- **[Critical | 90] `RSA-PKCS1-SHA256`**: Asymmetric/legacy cryptography exposed via source-code with long-term data shelf-life. *(Locations: `redacted://08fe6cbf13e6.ts:54`)*
- **[High | 72] `X.509 (id-ecPublicKey (prime256v1)-256) @ edge.sample-saas.example:443 [public_edge]`**: Quantum-vulnerable public-key certificate (external-tls); not an HNDL confidentiality risk, but requires WebPKI PQC migration tracking (ML-DSA). *(Locations: `N/A`)*
- **[Medium | 45] `crypto-js`**: JavaScript symmetric/hash library *(Locations: `N/A`)*
- **[Medium | 45] `jsonwebtoken`**: JWT signing/verification (audit RS256/ES256 usage) *(Locations: `N/A`)*
