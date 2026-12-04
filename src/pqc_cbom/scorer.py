"""Harvest-Now-Decrypt-Later (HNDL) risk scoring engine for CycloneDX CBOMs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Multipliers / base weights for transparent, auditable scoring.
SHELF_LIFE_WEIGHTS = {
    "ephemeral": 0,   # < 1 year (session tokens, transient cache)
    "medium": 15,     # 1 - 5 years
    "long": 35,       # 5 - 10+ years (health, financial, defense, IP -> prime HNDL target)
}

EXPOSURE_WEIGHTS = {
    "external-tls": 30,
    "origin-tls": 25,
    "cloud-pki": 25,
    "cloud-kms": 20,
    "source-code": 15,
    "third-party-library": 10,
    "unknown": 10,
}


@dataclass(frozen=True)
class ScoredFinding:
    """Scored cryptographic asset ready for triage tables and compliance reports."""

    bom_ref: str
    name: str
    quantum_status: str
    exposure_surface: str
    risk_tier: str  # Critical | High | Medium | Low | Safe
    score: int
    rationale: str
    nist_replacement: str
    locations: tuple[str, ...]
    flags: tuple[str, ...]


def _prop_map(comp: dict[str, Any]) -> dict[str, str]:
    return {p.get("name", ""): str(p.get("value", "")) for p in comp.get("properties", [])}


def _locations(comp: dict[str, Any]) -> tuple[str, ...]:
    occ = comp.get("evidence", {}).get("occurrences", [])
    locs: list[str] = []
    for o in occ:
        loc = o.get("location")
        line = o.get("line")
        if loc:
            locs.append(f"{loc}:{line}" if line is not None else str(loc))
    return tuple(locs)


def score_component(comp: dict[str, Any], data_shelf_life: str = "long") -> ScoredFinding:
    """Score one CycloneDX component using Data Shelf-Life x Quantum Vulnerability x Exposure."""
    if data_shelf_life not in SHELF_LIFE_WEIGHTS:
        raise ValueError(f"Invalid data_shelf_life '{data_shelf_life}'. Expected one of {sorted(SHELF_LIFE_WEIGHTS)}")

    props = _prop_map(comp)
    qstatus = props.get("pqc:quantum_status", "unknown")
    surface = props.get("pqc:exposure_surface", "unknown")
    replacement = props.get("pqc:nist_replacement", "Review migration path")
    flags: list[str] = []

    if props.get("pqc:cdn_origin_gap") == "true":
        flags.append("CDN-TO-ORIGIN-PQC-GAP")
    if props.get("pqc:exceeds_100_day_cap") == "true":
        flags.append("EXCEEDS-100-DAY-TLS-CAP-2027")

    if qstatus == "quantum-safe":
        # Even if TLS/cert uses safe crypto, flag 100-day renewal exposure if applicable
        if "EXCEEDS-100-DAY-TLS-CAP-2027" in flags:
            return ScoredFinding(
                bom_ref=comp.get("bom-ref", ""),
                name=comp.get("name", "unknown"),
                quantum_status=qstatus,
                exposure_surface=surface,
                risk_tier="Medium",
                score=45,
                rationale="Algorithm is quantum-safe, but certificate validity >100 days requires ACME/CLM automation before March 15, 2027.",
                nist_replacement=replacement,
                locations=_locations(comp),
                flags=tuple(flags),
            )
        return ScoredFinding(
            bom_ref=comp.get("bom-ref", ""),
            name=comp.get("name", "unknown"),
            quantum_status=qstatus,
            exposure_surface=surface,
            risk_tier="Safe",
            score=0,
            rationale="Quantum-resistant primitive or hybrid PQC group active.",
            nist_replacement=replacement,
            locations=_locations(comp),
            flags=tuple(flags),
        )

    if qstatus == "classically-broken":
        score = 98 if surface in ("external-tls", "origin-tls") else 95
        return ScoredFinding(
            bom_ref=comp.get("bom-ref", ""),
            name=comp.get("name", "unknown"),
            quantum_status=qstatus,
            exposure_surface=surface,
            risk_tier="Critical",
            score=score,
            rationale="Classically broken/deprecated primitive (MD5/SHA-1/3DES/RC4/TLS<1.2/RSA<2048); immediate remediation required independent of quantum timelines.",
            nist_replacement=replacement,
            locations=_locations(comp),
            flags=tuple(flags),
        )

    if qstatus == "review-dependency":
        score = 35 + EXPOSURE_WEIGHTS.get(surface, 10)
        return ScoredFinding(
            bom_ref=comp.get("bom-ref", ""),
            name=comp.get("name", "unknown"),
            quantum_status=qstatus,
            exposure_surface=surface,
            risk_tier="Medium",
            score=score,
            rationale=props.get("pqc:note", "Third-party cryptographic library requires vendor/upstream PQC roadmap check."),
            nist_replacement="Track upstream PQC release / vendor questionnaire",
            locations=_locations(comp),
            flags=tuple(flags),
        )

    asset_type = comp.get("cryptoProperties", {}).get("assetType", "")

    # Authentication certificates (X.509 / CloudCert) are not HNDL confidentiality risks;
    # score them High (migration planning + 100-day cap check) rather than above broken primitives.
    if asset_type == "certificate" and qstatus == "quantum-vulnerable":
        score = 72 + (10 if "EXCEEDS-100-DAY-TLS-CAP-2027" in flags else 0)
        rationale_parts = [
            f"Quantum-vulnerable public-key certificate ({surface}); not an HNDL confidentiality risk, "
            "but requires WebPKI PQC migration tracking (ML-DSA)"
        ]
        if "EXCEEDS-100-DAY-TLS-CAP-2027" in flags:
            rationale_parts.append("certificate validity exceeds March 2027 100-day cap (ACME automation needed)")
        return ScoredFinding(
            bom_ref=comp.get("bom-ref", ""),
            name=comp.get("name", "unknown"),
            quantum_status=qstatus,
            exposure_surface=surface,
            risk_tier="High",
            score=score,
            rationale="; ".join(rationale_parts) + ".",
            nist_replacement=replacement,
            locations=_locations(comp),
            flags=tuple(flags),
        )

    # Quantum-vulnerable asymmetric cryptography or unknown
    base = 40 if qstatus == "quantum-vulnerable" else 25
    score = base + SHELF_LIFE_WEIGHTS[data_shelf_life] + EXPOSURE_WEIGHTS.get(surface, 10)
    if "CDN-TO-ORIGIN-PQC-GAP" in flags:
        score = max(score, 85)
    if "EXCEEDS-100-DAY-TLS-CAP-2027" in flags:
        score = min(100, score + 10)
    score = min(100, score)

    if score >= 85:
        tier = "Critical"
    elif score >= 65:
        tier = "High"
    elif score >= 40:
        tier = "Medium"
    else:
        tier = "Low"

    rationale_parts = [
        f"Asymmetric/legacy cryptography exposed via {surface} with {data_shelf_life}-term data shelf-life"
    ]
    if "CDN-TO-ORIGIN-PQC-GAP" in flags:
        rationale_parts.append("CDN edge supports PQC, but origin link falls back to classical-only")
    if "EXCEEDS-100-DAY-TLS-CAP-2027" in flags:
        rationale_parts.append("certificate validity exceeds March 2027 100-day cap")

    return ScoredFinding(
        bom_ref=comp.get("bom-ref", ""),
        name=comp.get("name", "unknown"),
        quantum_status=qstatus,
        exposure_surface=surface,
        risk_tier=tier,
        score=score,
        rationale="; ".join(rationale_parts) + ".",
        nist_replacement=replacement,
        locations=_locations(comp),
        flags=tuple(flags),
    )


def score_cbom(cbom: dict[str, Any], data_shelf_life: str = "long") -> list[ScoredFinding]:
    """Score all components in a CycloneDX CBOM and return sorted highest-risk first."""
    findings = [score_component(c, data_shelf_life=data_shelf_life) for c in cbom.get("components", [])]
    return sorted(findings, key=lambda f: (-f.score, f.name.lower()))
