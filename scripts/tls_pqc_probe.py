#!/usr/bin/env python3
"""External & Origin TLS / Certificate PQC Probe.

Checks:
  1. Negotiated TLS version & cipher suite.
  2. Hybrid PQC KEM/group support (X25519MLKEM768, SecP256r1MLKEM768, etc.) via OpenSSL s_client.
  3. Leaf certificate key type/size, signature algorithm, validity duration in days,
     and exposure to the March 15, 2027 100-day TLS certificate cap.
  4. Optional CDN-to-origin PQC gap when --origin-ip is supplied.

Usage:
  python3 tls_pqc_probe.py --target api.example.com:443
  python3 tls_pqc_probe.py --target api.example.com --origin-ip 203.0.113.10 --out tls.json
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any

PQC_HYBRID_GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X448MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
)

CERT_VALIDITY_100_DAY_CAP = 100
CERT_CAP_EFFECTIVE_DATE = "2027-03-15"


def parse_target(raw: str) -> tuple[str, int]:
    """Split host[:port] into (host, port)."""
    raw = raw.strip()
    if raw.startswith("[") and "]:" in raw:
        host, port_s = raw[1:].split("]:", 1)
        return host, int(port_s)
    if ":" in raw and raw.count(":") == 1:
        host, port_s = raw.split(":", 1)
        return host, int(port_s)
    return raw, 443


def _run_openssl(args: list[str], timeout: int = 10) -> tuple[int, str, str]:
    """Execute openssl CLI with timeout and return (rc, stdout, stderr)."""
    if not shutil.which("openssl"):
        raise RuntimeError("openssl binary not found in PATH")
    proc = subprocess.run(
        ["openssl", *args],
        input="",
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def parse_s_client_output(stdout: str, stderr: str) -> dict[str, Any]:
    """Extract TLS version, cipher, negotiated group, and leaf cert metadata from s_client output."""
    combined = f"{stdout}\n{stderr}"
    result: dict[str, Any] = {
        "tls_version": None,
        "cipher": None,
        "negotiated_group": None,
        "pqc_hybrid_supported": False,
        "leaf_cert": {
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "validity_days": None,
            "exceeds_100_day_cap": None,
            "public_key_algorithm": None,
            "public_key_bits": None,
            "signature_algorithm": None,
        },
        "raw_error": None,
    }

    proto_m = re.search(r"Protocol\s*:\s*(\S+)", combined)
    if proto_m:
        result["tls_version"] = proto_m.group(1)

    for candidate in re.findall(r"Cipher\s*(?::|is)\s*(\S+)", combined):
        if candidate not in ("0000", "(NONE)"):
            result["cipher"] = candidate
            break

    group_m = re.search(
        r"(?:Negotiated TLS1\.3 group|Server Temp Key)\s*:\s*([^\r\n]+)",
        combined,
    )
    if group_m:
        group_val = group_m.group(1).strip()
        result["negotiated_group"] = group_val
        result["pqc_hybrid_supported"] = any(
            pqc in group_val.upper() for pqc in ("MLKEM", "ML-KEM", "KYBER")
        )

    pem_m = re.search(
        r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)",
        stdout,
        re.DOTALL,
    )
    if pem_m:
        result["leaf_cert"] = inspect_pem_certificate(pem_m.group(1))

    if result["tls_version"] is None and result["cipher"] is None:
        first_err = next(
            (line.strip() for line in stderr.splitlines() if "error" in line.lower() or "errno" in line.lower()),
            stderr.strip()[:240] if stderr.strip() else "TLS handshake failed",
        )
        result["raw_error"] = first_err

    return result


def inspect_pem_certificate(pem_text: str) -> dict[str, Any]:
    """Parse leaf X.509 PEM certificate attributes using `openssl x509 -noout -text`."""
    cert_info: dict[str, Any] = {
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "validity_days": None,
        "exceeds_100_day_cap": None,
        "public_key_algorithm": None,
        "public_key_bits": None,
        "signature_algorithm": None,
    }
    if not shutil.which("openssl"):
        return cert_info

    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-text", "-dates", "-subject", "-issuer"],
        input=pem_text,
        text=True,
        capture_output=True,
        timeout=5,
    )
    text = proc.stdout

    subj_m = re.search(r"^\s*Subject:\s*(.+)$", text, re.MULTILINE)
    if subj_m:
        cert_info["subject"] = subj_m.group(1).strip()

    iss_m = re.search(r"^\s*Issuer:\s*(.+)$", text, re.MULTILINE)
    if iss_m:
        cert_info["issuer"] = iss_m.group(1).strip()

    sig_m = re.search(r"^\s*Signature Algorithm:\s*(.+)$", text, re.MULTILINE)
    if sig_m:
        cert_info["signature_algorithm"] = sig_m.group(1).strip()

    pk_m = re.search(r"Public Key Algorithm:\s*(.+)", text)
    if pk_m:
        cert_info["public_key_algorithm"] = pk_m.group(1).strip()

    bits_m = re.search(r"Public-Key:\s*\((\d+)\s*bit\b", text)
    if bits_m:
        cert_info["public_key_bits"] = int(bits_m.group(1))
    curve_m = re.search(r"ASN1 OID:\s*(\S+)", text)
    if curve_m and cert_info["public_key_algorithm"]:
        cert_info["public_key_algorithm"] = f"{cert_info['public_key_algorithm']} ({curve_m.group(1)})"

    nb_m = re.search(r"notBefore=(.+)", text)
    na_m = re.search(r"notAfter=(.+)", text)
    if nb_m and na_m:
        cert_info["not_before"] = nb_m.group(1).strip()
        cert_info["not_after"] = na_m.group(1).strip()
        nb_dt = _parse_openssl_date(cert_info["not_before"])
        na_dt = _parse_openssl_date(cert_info["not_after"])
        if nb_dt and na_dt:
            days = round((na_dt - nb_dt).total_seconds() / 86400, 1)
            cert_info["validity_days"] = days
            cert_info["exceeds_100_day_cap"] = days > CERT_VALIDITY_100_DAY_CAP

    return cert_info


def _parse_openssl_date(raw_date: str) -> datetime | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(raw_date, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def probe_endpoint(
    host: str,
    port: int = 443,
    connect_ip: str | None = None,
    timeout: int = 10,
) -> dict[str, Any]:
    """Probe a TLS endpoint for protocol, PQC hybrid group, and certificate posture."""
    connect_target = f"{connect_ip}:{port}" if connect_ip else f"{host}:{port}"
    groups_arg = ":".join([*PQC_HYBRID_GROUPS, "X25519", "prime256v1", "secp384r1"])

    cmd = [
        "s_client",
        "-connect",
        connect_target,
        "-servername",
        host,
        "-groups",
        groups_arg,
        "-showcerts",
    ]
    _, stdout, stderr = _run_openssl(cmd, timeout=timeout)
    parsed = parse_s_client_output(stdout, stderr)

    # Fallback without custom -groups if older OpenSSL rejected ML-KEM group names
    if parsed["raw_error"] and "group" in parsed["raw_error"].lower():
        fallback_cmd = [
            "s_client",
            "-connect",
            connect_target,
            "-servername",
            host,
            "-showcerts",
        ]
        _, stdout, stderr = _run_openssl(fallback_cmd, timeout=timeout)
        parsed = parse_s_client_output(stdout, stderr)

    parsed["host"] = host
    parsed["port"] = port
    parsed["connect_ip"] = connect_ip
    return parsed


def assess_cdn_origin_gap(
    public_probe: dict[str, Any],
    origin_probe: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compare public edge vs direct origin probes to detect CDN-to-origin PQC gaps."""
    if origin_probe is None:
        return {
            "checked": False,
            "cdn_to_origin_pqc_gap": None,
            "note": "No --origin-ip supplied; probe tested public edge only.",
        }

    pub_pqc = bool(public_probe.get("pqc_hybrid_supported"))
    orig_pqc = bool(origin_probe.get("pqc_hybrid_supported"))
    gap = pub_pqc and not orig_pqc

    return {
        "checked": True,
        "public_pqc_supported": pub_pqc,
        "origin_pqc_supported": orig_pqc,
        "cdn_to_origin_pqc_gap": gap,
        "note": (
            "CDN edge negotiates PQC hybrid key exchange, but origin server falls back to classical-only."
            if gap
            else "Public edge and origin PQC states are aligned."
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe external and origin TLS endpoints for PQC key exchange and 100-day cert readiness."
    )
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        help="Target host[:port] (repeatable).",
    )
    parser.add_argument(
        "--origin-ip",
        default=None,
        help="Optional direct origin IP (used when probing single target behind CDN).",
    )
    parser.add_argument("--timeout", type=int, default=10, help="Handshake timeout in seconds.")
    parser.add_argument("--out", default="-", help="Output JSON path (default: stdout).")
    args = parser.parse_args(argv)

    endpoints: list[dict[str, Any]] = []
    for raw_target in args.target:
        host, port = parse_target(raw_target)
        pub = probe_endpoint(host, port, timeout=args.timeout)
        orig = (
            probe_endpoint(host, port, connect_ip=args.origin_ip, timeout=args.timeout)
            if args.origin_ip and len(args.target) == 1
            else None
        )
        endpoints.append(
            {
                "target": f"{host}:{port}",
                "public_edge": pub,
                "origin": orig,
                "cdn_origin_assessment": assess_cdn_origin_gap(pub, orig),
            }
        )

    payload = {
        "tool": "pqc-cbom-tls-probe",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cert_100_day_cap_effective": CERT_CAP_EFFECTIVE_DATE,
        "endpoints": endpoints,
    }

    text = json.dumps(payload, indent=2)
    if args.out == "-":
        print(text)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
