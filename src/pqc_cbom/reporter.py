"""White-label compliance and HNDL executive report generator."""

from __future__ import annotations

from collections import Counter
from typing import Any

from .scorer import ScoredFinding, score_cbom

COMPLIANCE_PROFILES: dict[str, dict[str, Any]] = {
    "fintech": {
        "title": "Fintech & SaaS Cryptographic Posture (PCI DSS v4.0.1 & PQC Readiness)",
        "frameworks": [
            "**PCI DSS v4.0.1 Req. 12.3.3 & 4.2.1.1:** Formal inventory of cipher suites, protocols, keys, and certificates with annual review and remediation planning.",
            "**CA/B Forum 100-Day TLS Cap (March 15, 2027):** Public TLS certificate validity shrinks to 100 days, requiring ACME/CLM automation.",
            "**NIST IR 8547 & FIPS 203/204/205:** Roadmap for migrating RSA/ECC key exchange and signatures to ML-KEM and ML-DSA.",
            "**EU DORA (where applicable):** ICT cryptographic asset visibility and third-party dependency risk governance.",
        ],
    },
    "govcon": {
        "title": "Defense & GovCon Cryptographic Posture (CNSA 2.0 & FIPS Alignment)",
        "frameworks": [
            "**NSA CNSA 2.0 (Jan 1, 2027 Acquisition Gate):** New National Security System acquisitions require CNSA 2.0 alignment (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512).",
            "**NIST FIPS 203 / 204 / 205 & IR 8547:** Transitioning legacy asymmetric primitives (RSA, ECDSA, ECDH) out of codebases, firmware, and PKI.",
            "**FIPS 140-3 Baseline:** Retiring classically deprecated algorithms (MD5, SHA-1, 3DES, RC4, TLS < 1.2).",
        ],
    },
}


def render_markdown_report(
    cbom: dict[str, Any],
    profile_name: str = "fintech",
    data_shelf_life: str = "long",
    partner_brand: str = "[Partner Security Advisory]",
) -> str:
    """Generate an unbranded/co-brandable Markdown report from a CycloneDX CBOM."""
    if profile_name not in COMPLIANCE_PROFILES:
        raise ValueError(f"Unknown profile '{profile_name}'. Expected one of {sorted(COMPLIANCE_PROFILES)}")

    profile = COMPLIANCE_PROFILES[profile_name]
    app_name = cbom.get("metadata", {}).get("component", {}).get("name", "Client Environment")
    timestamp = cbom.get("metadata", {}).get("timestamp", "unknown")
    findings = score_cbom(cbom, data_shelf_life=data_shelf_life)

    tier_counts = Counter(f.risk_tier for f in findings)
    actionable = [f for f in findings if f.risk_tier in ("Critical", "High")]
    deps = [f for f in findings if f.quantum_status == "review-dependency"]
    safe = [f for f in findings if f.risk_tier == "Safe"]

    lines = [
        f"# PQC Readiness & Cryptographic Inventory Report — {app_name}",
        f"**Prepared by:** {partner_brand}  ",
        f"**CBOM Standard:** CycloneDX {cbom.get('specVersion', '1.6')}  ",
        f"**Snapshot Timestamp:** `{timestamp}`  ",
        f"**Assumed Data Shelf-Life:** `{data_shelf_life}`  ",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        "| Risk Tier | Count | Interpretation |",
        "| :--- | ---: | :--- |",
        f"| **Critical** | {tier_counts.get('Critical', 0)} | Classically broken primitives or high-exposure HNDL/origin-gap findings — fix first. |",
        f"| **High** | {tier_counts.get('High', 0)} | Quantum-vulnerable RSA/ECC protecting external TLS, cloud PKI, or long-lived data. |",
        f"| **Medium** | {tier_counts.get('Medium', 0)} | Third-party crypto libraries needing vendor checks, or >100-day TLS cert automation gaps. |",
        f"| **Low** | {tier_counts.get('Low', 0)} | Lower-exposure asymmetric usage; include in scheduled crypto-agility roadmap. |",
        f"| **Safe** | {tier_counts.get('Safe', 0)} | Quantum-resistant primitives (AES-256, SHA-256+, ML-KEM/ML-DSA) — no action needed. |",
        "",
        f"### Applicable Compliance Alignment: {profile['title']}",
    ]
    for fw in profile["frameworks"]:
        lines.append(f"- {fw}")
    lines.append("")

    lines.extend(["## 2. Priority Remediation Matrix (Critical & High)", ""])
    if actionable:
        lines.extend(
            [
                "| Tier | Score | Asset | Surface | Flags | Recommended Target |",
                "| :--- | ---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in actionable:
            flags_str = ", ".join(f.flags) if f.flags else "-"
            lines.append(
                f"| **{f.risk_tier}** | {f.score} | `{f.name}` | {f.exposure_surface} | {flags_str} | {f.nist_replacement} |"
            )
    else:
        lines.append("_No Critical or High findings detected in this snapshot._")
    lines.append("")

    lines.extend(["## 3. Third-Party Crypto Library & Supplier Exposure", ""])
    if deps:
        lines.extend(["| Package / Component | Action Required |", "| :--- | :--- |"])
        for d in deps:
            lines.append(f"| `{d.name}` | {d.rationale} |")
    else:
        lines.append("_No third-party cryptographic dependencies flagged in this snapshot._")
    lines.append("")

    lines.extend(["## 4. Confirmed Quantum-Safe Baseline (No Action Needed)", ""])
    if safe:
        for s in safe:
            lines.append(f"- `{s.name}` ({s.exposure_surface}) — {s.rationale}")
    else:
        lines.append("_No explicit quantum-safe primitives recorded in this snapshot._")
    lines.append("")

    lines.extend(
        [
            "## 5. Detailed Evidence Appendix",
            "",
        ]
    )
    for f in findings:
        if f.risk_tier == "Safe":
            continue
        loc_preview = ", ".join(f.locations[:5]) if f.locations else "N/A"
        lines.append(f"- **[{f.risk_tier} | {f.score}] `{f.name}`**: {f.rationale} *(Locations: `{loc_preview}`)*")

    lines.append("")
    return "\n".join(lines)
