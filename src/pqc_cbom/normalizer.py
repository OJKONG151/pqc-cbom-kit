"""Normalize heterogeneous scanner outputs into a unified CycloneDX 1.6/1.7 CBOM."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
import uuid

from .models import KNOWN_CRYPTO_PACKAGES, classify_algorithm, make_property, stable_bom_ref

SUPPORTED_SCHEMAS = {
    "1.6": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "1.7": "http://cyclonedx.org/schema/bom-1.7.schema.json",
}


def _load_json(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _extract_semgrep_algo(result: dict[str, Any]) -> str:
    check_id = result.get("check_id", "").lower()
    meta = result.get("extra", {}).get("metadata", {})
    raw_lines = result.get("extra", {}).get("lines", "")
    lines = "" if raw_lines.strip().lower() == "requires login" else raw_lines
    combined = f"{lines} {check_id}".lower()

    # Check explicit code lines first when available so generic metadata like "AES-256" gets refined (e.g. AES-256-GCM).
    search_space = lines.lower() if lines.strip() else ""
    algo_tokens = (
        ("md5", "MD5"),
        ("sha1", "SHA-1"),
        ("sha256", "SHA-256"),
        ("sha384", "SHA-384"),
        ("sha512", "SHA-512"),
        ("des-ede3", "3DES"),
        ("rc4", "RC4"),
        ("aes-128-ecb", "AES-128-ECB"),
        ("aes-256-gcm", "AES-256-GCM"),
        ("aes-256-cbc", "AES-256-CBC"),
        ("rs256", "RS256"),
        ("rs384", "RS384"),
        ("rs512", "RS512"),
        ("es256", "ES256"),
        ("es384", "ES384"),
        ("ps256", "PS256"),
        ("rsa-oaep", "RSA"),
        ("rsassa", "RSA"),
        ("rsa-pss", "RSA"),
        ("rsa", "RSA"),
        ("ed25519", "Ed25519"),
        ("x25519", "X25519"),
        ("ecdsa", "ECDSA"),
        ("ecdh", "ECDH"),
        ("diffiehellman", "DH"),
        ("tlsv1.1", "TLSv1.1"),
        ("tlsv1_1", "TLSv1.1"),
        ("tlsv1_method", "TLSv1.0"),
        ("'tlsv1'", "TLSv1.0"),
        ("::ec", "EC"),
        ('"ec"', "EC"),
        ("createsign", "AsymmetricSign"),
        ("createverify", "AsymmetricVerify"),
        ("publicencrypt", "AsymmetricEncrypt"),
    )
    if search_space:
        for token, canonical in algo_tokens:
            if token in search_space:
                return canonical

    if meta.get("algorithm"):
        return str(meta["algorithm"])

    for token, canonical in algo_tokens:
        if token in combined:
            return canonical
    return meta.get("pqc_category", "unknown-crypto")


def parse_semgrep(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert Semgrep JSON findings into normalized crypto-asset component dicts."""
    components: list[dict[str, Any]] = []
    for item in data.get("results", []):
        algo = _extract_semgrep_algo(item)
        profile = classify_algorithm(algo)
        path = item.get("path", "unknown")
        line = item.get("start", {}).get("line")
        rule_id = item.get("check_id", "semgrep-rule")
        meta = item.get("extra", {}).get("metadata", {})

        qstatus = profile.quantum_status
        if qstatus == "unknown":
            if meta.get("pqc_category") == "classical-weakness":
                qstatus = "classically-broken"
            elif meta.get("quantum_vulnerable") is True:
                qstatus = "quantum-vulnerable"
            elif meta.get("quantum_vulnerable") is False:
                qstatus = "quantum-safe"

        components.append(
            {
                "type": "cryptographic-asset",
                "name": profile.canonical_name,
                "bom-ref": stable_bom_ref("crypto", profile.canonical_name, path, str(line or "")),
                "evidence": {
                    "occurrences": [
                        {
                            "location": path,
                            **({"line": int(line)} if line is not None else {}),
                            "additionalContext": f"rule:{rule_id}",
                        }
                    ]
                },
                "cryptoProperties": {
                    "assetType": "protocol" if profile.primitive == "protocol" else "algorithm",
                    "algorithmProperties": {
                        "primitive": profile.primitive,
                    },
                },
                "properties": [
                    make_property("pqc:source", "semgrep"),
                    make_property("pqc:rule_id", rule_id),
                    make_property("pqc:quantum_status", qstatus),
                    make_property("pqc:nist_replacement", meta.get("nist_replacement", profile.nist_replacement)),
                    make_property("pqc:exposure_surface", "source-code"),
                ],
            }
        )
    return components


def parse_cyclonedx_bom(data: dict[str, Any], source_label: str) -> list[dict[str, Any]]:
    """Ingest existing CycloneDX 1.6/1.7 CBOM (CBOMkit) or SBOM (cdxgen) components."""
    components: list[dict[str, Any]] = []
    for comp in data.get("components", []):
        ctype = comp.get("type", "")
        name = comp.get("name", "unknown")

        if ctype == "cryptographic-asset":
            crypto_props = comp.get("cryptoProperties", {})
            asset_type = crypto_props.get("assetType", "algorithm")
            profile = classify_algorithm(name)

            props = list(comp.get("properties", []))
            prop_names = {p.get("name") for p in props}
            if "pqc:source" not in prop_names:
                props.append(make_property("pqc:source", source_label))
            if "pqc:quantum_status" not in prop_names:
                props.append(make_property("pqc:quantum_status", profile.quantum_status))
            if "pqc:nist_replacement" not in prop_names:
                props.append(make_property("pqc:nist_replacement", profile.nist_replacement))

            components.append(
                {
                    "type": "cryptographic-asset",
                    "name": name,
                    "bom-ref": comp.get("bom-ref") or stable_bom_ref("crypto", source_label, name, asset_type),
                    **({"evidence": comp["evidence"]} if "evidence" in comp else {}),
                    "cryptoProperties": crypto_props,
                    "properties": props,
                }
            )
            continue

        # Flag known cryptographic third-party packages from SBOMs (cdxgen)
        lower_name = name.lower().split("/")[-1]
        for pkg_key, note in KNOWN_CRYPTO_PACKAGES.items():
            if pkg_key == lower_name or pkg_key in name.lower():
                version = comp.get("version", "")
                purl = comp.get("purl", "")
                components.append(
                    {
                        "type": "library",
                        "name": name,
                        **({"version": version} if version else {}),
                        **({"purl": purl} if purl else {}),
                        "bom-ref": comp.get("bom-ref") or stable_bom_ref("lib", name, version),
                        "properties": [
                            make_property("pqc:source", source_label),
                            make_property("pqc:crypto_library", "true"),
                            make_property("pqc:quantum_status", "review-dependency"),
                            make_property("pqc:exposure_surface", "third-party-library"),
                            make_property("pqc:note", note),
                        ],
                    }
                )
                break

    return components


def parse_tls_probe(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert scripts/tls_pqc_probe.py output into CycloneDX crypto-asset components."""
    components: list[dict[str, Any]] = []
    for ep in data.get("endpoints", []):
        target = ep.get("target", "unknown")
        gap_info = ep.get("cdn_origin_assessment", {})

        for role, probe in (("public_edge", ep.get("public_edge")), ("origin", ep.get("origin"))):
            if not probe or probe.get("raw_error"):
                continue

            proto = probe.get("tls_version") or "TLS"
            group = probe.get("negotiated_group") or "unknown"
            pqc_ok = bool(probe.get("pqc_hybrid_supported"))
            proto_profile = classify_algorithm(group if pqc_ok else proto)

            proto_props = [
                make_property("pqc:source", "tls-probe"),
                make_property("pqc:endpoint_role", role),
                make_property("pqc:target", target),
                make_property("pqc:tls_version", proto),
                make_property("pqc:negotiated_group", group),
                make_property("pqc:hybrid_pqc_supported", str(pqc_ok).lower()),
                make_property(
                    "pqc:quantum_status",
                    "quantum-safe" if pqc_ok else proto_profile.quantum_status,
                ),
                make_property("pqc:nist_replacement", proto_profile.nist_replacement),
                make_property("pqc:exposure_surface", "external-tls" if role == "public_edge" else "origin-tls"),
            ]
            if role == "origin" and gap_info.get("cdn_to_origin_pqc_gap"):
                proto_props.append(make_property("pqc:cdn_origin_gap", "true"))

            components.append(
                {
                    "type": "cryptographic-asset",
                    "name": f"{proto} ({group}) @ {target} [{role}]",
                    "bom-ref": stable_bom_ref("tls", target, role, proto, group),
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {
                            "type": "tls",
                            "version": proto,
                            "cipherSuites": [{"name": probe["cipher"]}] if probe.get("cipher") else [],
                        },
                    },
                    "properties": proto_props,
                }
            )

            cert = probe.get("leaf_cert") or {}
            if cert.get("public_key_algorithm"):
                pk_label = cert["public_key_algorithm"]
                if cert.get("public_key_bits"):
                    pk_label = f"{pk_label}-{cert['public_key_bits']}"
                cert_profile = classify_algorithm(pk_label)
                exceeds_100 = cert.get("exceeds_100_day_cap")
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "name": f"X.509 ({pk_label}) @ {target} [{role}]",
                        "bom-ref": stable_bom_ref("cert", target, role, pk_label),
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": cert.get("subject") or target,
                                "issuerName": cert.get("issuer") or "unknown",
                                "notValidBefore": cert.get("not_before") or "",
                                "notValidAfter": cert.get("not_after") or "",
                            },
                        },
                        "properties": [
                            make_property("pqc:source", "tls-probe"),
                            make_property("pqc:endpoint_role", role),
                            make_property("pqc:target", target),
                            make_property("pqc:public_key", pk_label),
                            make_property("pqc:signature_algorithm", cert.get("signature_algorithm") or "unknown"),
                            make_property("pqc:validity_days", cert.get("validity_days") or ""),
                            make_property("pqc:exceeds_100_day_cap", str(exceeds_100).lower() if exceeds_100 is not None else "unknown"),
                            make_property("pqc:quantum_status", cert_profile.quantum_status),
                            make_property("pqc:nist_replacement", cert_profile.nist_replacement),
                            make_property("pqc:exposure_surface", "external-tls" if role == "public_edge" else "origin-tls"),
                        ],
                    }
                )
    return components


def parse_cloud_inventory(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert AWS/GCP/Azure read-only inventory JSON into CycloneDX crypto-asset components."""
    provider = data.get("provider", "cloud")
    region = data.get("region", "unknown")
    components: list[dict[str, Any]] = []

    for cert in data.get("certificates", []):
        alg = cert.get("key_algorithm") or "X.509-Managed"
        profile = classify_algorithm(alg)
        name = cert.get("domain") or cert.get("name") or cert.get("id") or cert.get("arn") or "cloud-cert"
        components.append(
            {
                "type": "cryptographic-asset",
                "name": f"CloudCert ({alg}) {name}",
                "bom-ref": stable_bom_ref("cloud-cert", provider, region, str(name), alg),
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": str(name),
                    },
                },
                "properties": [
                    make_property("pqc:source", f"cloud-{provider}"),
                    make_property("pqc:region", region),
                    make_property("pqc:quantum_status", profile.quantum_status),
                    make_property("pqc:nist_replacement", profile.nist_replacement),
                    make_property("pqc:exposure_surface", "cloud-pki"),
                ],
            }
        )

    for key in data.get("kms_keys", []):
        spec = key.get("key_spec") or key.get("algorithm") or key.get("kty") or "unknown"
        profile = classify_algorithm(spec)
        key_id = key.get("key_id") or "kms-key"
        # Shorten long ARNs/resource names to trailing ID for hygiene
        short_id = str(key_id).split("/")[-1]
        components.append(
            {
                "type": "cryptographic-asset",
                "name": f"KMS ({spec}) {short_id}",
                "bom-ref": stable_bom_ref("kms", provider, region, short_id, spec),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "key",
                        "state": str(key.get("key_state") or key.get("state") or "active").lower(),
                    },
                },
                "properties": [
                    make_property("pqc:source", f"cloud-{provider}"),
                    make_property("pqc:region", region),
                    make_property("pqc:key_spec", spec),
                    make_property("pqc:quantum_status", profile.quantum_status),
                    make_property("pqc:nist_replacement", profile.nist_replacement),
                    make_property("pqc:exposure_surface", "cloud-kms"),
                ],
            }
        )

    for pol in data.get("tls_policies", []):
        domain = pol.get("domain", "api-gw")
        for sec_pol in pol.get("security_policies", []):
            is_legacy_10 = "1_0" in str(sec_pol) or "1_1" in str(sec_pol)
            qstatus = "classically-broken" if is_legacy_10 else "quantum-vulnerable"
            components.append(
                {
                    "type": "cryptographic-asset",
                    "name": f"APIGW Policy ({sec_pol}) @ {domain}",
                    "bom-ref": stable_bom_ref("apigw", provider, domain, str(sec_pol)),
                    "cryptoProperties": {"assetType": "protocol"},
                    "properties": [
                        make_property("pqc:source", f"cloud-{provider}"),
                        make_property("pqc:quantum_status", qstatus),
                        make_property("pqc:nist_replacement", "TLS 1.3 + hybrid ML-KEM policy"),
                        make_property("pqc:exposure_surface", "external-tls"),
                    ],
                }
            )

    return components


def deduplicate_components(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse duplicate crypto assets by (type, name, assetType) while merging occurrences."""
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    for comp in components:
        ctype = comp.get("type", "")
        name = comp.get("name", "")
        asset_type = comp.get("cryptoProperties", {}).get("assetType", "")
        key = (ctype, name.lower(), asset_type)

        if key not in merged:
            merged[key] = comp
            continue

        existing = merged[key]
        new_occ = comp.get("evidence", {}).get("occurrences", [])
        if new_occ:
            ev = existing.setdefault("evidence", {})
            occ_list = ev.setdefault("occurrences", [])
            seen = {(o.get("location"), o.get("line"), o.get("additionalContext")) for o in occ_list}
            for o in new_occ:
                sig = (o.get("location"), o.get("line"), o.get("additionalContext"))
                if sig not in seen:
                    occ_list.append(o)
                    seen.add(sig)

        # Merge unique properties
        existing_props = existing.setdefault("properties", [])
        existing_kv = {(p.get("name"), p.get("value")) for p in existing_props}
        for p in comp.get("properties", []):
            kv = (p.get("name"), p.get("value"))
            if kv not in existing_kv:
                existing_props.append(p)
                existing_kv.add(kv)

    return list(merged.values())


def build_unified_cbom(
    project_name: str,
    schema_version: str = "1.6",
    semgrep_paths: list[str] | None = None,
    cbomkit_paths: list[str] | None = None,
    cdxgen_paths: list[str] | None = None,
    tls_paths: list[str] | None = None,
    cloud_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Build a unified, deduplicated CycloneDX CBOM JSON document from all scan inputs."""
    if schema_version not in SUPPORTED_SCHEMAS:
        raise ValueError(f"Unsupported schema_version '{schema_version}'. Choose from {sorted(SUPPORTED_SCHEMAS)}")

    raw_components: list[dict[str, Any]] = []
    for p in semgrep_paths or []:
        raw_components.extend(parse_semgrep(_load_json(p)))
    for p in cbomkit_paths or []:
        raw_components.extend(parse_cyclonedx_bom(_load_json(p), "cbomkit"))
    for p in cdxgen_paths or []:
        raw_components.extend(parse_cyclonedx_bom(_load_json(p), "cdxgen"))
    for p in tls_paths or []:
        raw_components.extend(parse_tls_probe(_load_json(p)))
    for p in cloud_paths or []:
        raw_components.extend(parse_cloud_inventory(_load_json(p)))

    deduped = deduplicate_components(raw_components)

    return {
        "$schema": SUPPORTED_SCHEMAS[schema_version],
        "bomFormat": "CycloneDX",
        "specVersion": schema_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqc-cbom-kit",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": project_name,
                "bom-ref": stable_bom_ref("app", project_name),
            },
        },
        "components": deduped,
    }
