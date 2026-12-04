"""Shared cryptographic classification tables and CycloneDX helper models."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any


@dataclass(frozen=True)
class AlgorithmProfile:
    """Normalized classification metadata for a cryptographic primitive or protocol."""

    canonical_name: str
    primitive: str  # e.g., pke, signature, key-agree, hash, block-cipher, protocol, kem
    quantum_status: str  # "classically-broken" | "quantum-vulnerable" | "quantum-safe" | "unknown"
    nist_replacement: str
    classical_bits_note: str = ""


# Canonical classification table so normalizer and scorer handle variants uniformly.
ALGORITHM_CATALOG: dict[str, AlgorithmProfile] = {
    "RSA": AlgorithmProfile("RSA", "pke", "quantum-vulnerable", "ML-KEM / ML-DSA"),
    "ECDSA": AlgorithmProfile("ECDSA", "signature", "quantum-vulnerable", "ML-DSA / SLH-DSA"),
    "ECDH": AlgorithmProfile("ECDH", "key-agree", "quantum-vulnerable", "ML-KEM (hybrid X25519MLKEM768)"),
    "EC": AlgorithmProfile("EC", "pke", "quantum-vulnerable", "ML-KEM / ML-DSA"),
    "ED25519": AlgorithmProfile("Ed25519", "signature", "quantum-vulnerable", "ML-DSA"),
    "X25519": AlgorithmProfile("X25519", "key-agree", "quantum-vulnerable", "X25519MLKEM768"),
    "DSA": AlgorithmProfile("DSA", "signature", "quantum-vulnerable", "ML-DSA"),
    "DH": AlgorithmProfile("DH", "key-agree", "quantum-vulnerable", "ML-KEM"),
    "RS256": AlgorithmProfile("RSA-PKCS1-SHA256", "signature", "quantum-vulnerable", "ML-DSA"),
    "RS384": AlgorithmProfile("RSA-PKCS1-SHA384", "signature", "quantum-vulnerable", "ML-DSA"),
    "RS512": AlgorithmProfile("RSA-PKCS1-SHA512", "signature", "quantum-vulnerable", "ML-DSA"),
    "ES256": AlgorithmProfile("ECDSA-P256-SHA256", "signature", "quantum-vulnerable", "ML-DSA"),
    "ES384": AlgorithmProfile("ECDSA-P384-SHA384", "signature", "quantum-vulnerable", "ML-DSA"),
    "PS256": AlgorithmProfile("RSA-PSS-SHA256", "signature", "quantum-vulnerable", "ML-DSA"),
    "MD5": AlgorithmProfile("MD5", "hash", "classically-broken", "SHA-256 / SHA-384"),
    "SHA1": AlgorithmProfile("SHA-1", "hash", "classically-broken", "SHA-256 / SHA-384"),
    "SHA-1": AlgorithmProfile("SHA-1", "hash", "classically-broken", "SHA-256 / SHA-384"),
    "DES": AlgorithmProfile("DES", "block-cipher", "classically-broken", "AES-256-GCM"),
    "3DES": AlgorithmProfile("3DES", "block-cipher", "classically-broken", "AES-256-GCM"),
    "DES-EDE3-CBC": AlgorithmProfile("3DES-CBC", "block-cipher", "classically-broken", "AES-256-GCM"),
    "RC4": AlgorithmProfile("RC4", "stream-cipher", "classically-broken", "AES-256-GCM / ChaCha20-Poly1305"),
    "AES-128": AlgorithmProfile("AES-128", "block-cipher", "quantum-vulnerable", "AES-256-GCM (CNSA 2.0)"),
    "AES-128-ECB": AlgorithmProfile("AES-128-ECB", "block-cipher", "classically-broken", "AES-256-GCM"),
    "AES-256": AlgorithmProfile("AES-256", "block-cipher", "quantum-safe", "Retain (128-bit post-Grover security)"),
    "AES-256-GCM": AlgorithmProfile("AES-256-GCM", "ae", "quantum-safe", "Retain (CNSA 2.0 compliant)"),
    "AES-256-CBC": AlgorithmProfile("AES-256-CBC", "block-cipher", "quantum-safe", "Prefer AES-256-GCM"),
    "SHA-256": AlgorithmProfile("SHA-256", "hash", "quantum-safe", "Retain (or SHA-384 for CNSA 2.0)"),
    "SHA-384": AlgorithmProfile("SHA-384", "hash", "quantum-safe", "Retain (CNSA 2.0 compliant)"),
    "SHA-512": AlgorithmProfile("SHA-512", "hash", "quantum-safe", "Retain (CNSA 2.0 compliant)"),
    "ML-KEM": AlgorithmProfile("ML-KEM", "kem", "quantum-safe", "FIPS 203 compliant"),
    "MLKEM768": AlgorithmProfile("ML-KEM-768", "kem", "quantum-safe", "FIPS 203 compliant"),
    "ML-KEM-768": AlgorithmProfile("ML-KEM-768", "kem", "quantum-safe", "FIPS 203 compliant"),
    "ML-KEM-1024": AlgorithmProfile("ML-KEM-1024", "kem", "quantum-safe", "CNSA 2.0 compliant"),
    "X25519MLKEM768": AlgorithmProfile("X25519MLKEM768", "kem", "quantum-safe", "Hybrid FIPS 203 compliant"),
    "SECP256R1MLKEM768": AlgorithmProfile("SecP256r1MLKEM768", "kem", "quantum-safe", "Hybrid FIPS 203 compliant"),
    "ML-DSA": AlgorithmProfile("ML-DSA", "signature", "quantum-safe", "FIPS 204 compliant"),
    "SLH-DSA": AlgorithmProfile("SLH-DSA", "signature", "quantum-safe", "FIPS 205 compliant"),
    "TLSV1": AlgorithmProfile("TLSv1.0", "protocol", "classically-broken", "TLSv1.3 + hybrid ML-KEM"),
    "TLSV1.1": AlgorithmProfile("TLSv1.1", "protocol", "classically-broken", "TLSv1.3 + hybrid ML-KEM"),
    "TLSV1.2": AlgorithmProfile("TLSv1.2", "protocol", "quantum-vulnerable", "TLSv1.3 + X25519MLKEM768"),
    "TLSV1.3": AlgorithmProfile("TLSv1.3", "protocol", "quantum-vulnerable", "Enable X25519MLKEM768 hybrid group"),
}

# Popular third-party packages that wrap or supply cryptography in SBOMs.
KNOWN_CRYPTO_PACKAGES: dict[str, str] = {
    "jsonwebtoken": "JWT signing/verification (audit RS256/ES256 usage)",
    "jose": "JOSE/JWE/JWT crypto library",
    "node-forge": "JavaScript TLS/PKI/RSA/AES implementation",
    "crypto-js": "JavaScript symmetric/hash library",
    "bcryptjs": "Password hashing",
    "cryptography": "Python pyca/cryptography (RSA/EC/AES/PQC readiness)",
    "pycryptodome": "Python cryptographic primitives",
    "pyjwt": "Python JWT signing/verification",
    "paramiko": "Python SSH2 protocol library (audit host/KEX keys)",
    "bouncy-castle": "JVM/C# cryptographic provider",
    "bcprov": "Bouncy Castle JCA provider",
    "openssl": "OpenSSL TLS/crypto library (verify >=3.5 for native ML-KEM)",
    "golang.org/x/crypto": "Go extended crypto/SSH/TLS packages",
    "rustls": "Rust TLS implementation",
}


def classify_algorithm(name: str | None) -> AlgorithmProfile:
    """Resolve an algorithm or protocol string to a normalized AlgorithmProfile."""
    if not name:
        return AlgorithmProfile("UNKNOWN", "unknown", "unknown", "Manual review required")

    cleaned = name.strip()
    upper = cleaned.upper()

    if upper in ALGORITHM_CATALOG:
        return ALGORITHM_CATALOG[upper]

    # Prefix / substring matching for parameterized strings like RSA-2048, ECC_NIST_P256, rsaEncryption
    if "MLKEM" in upper or "ML-KEM" in upper:
        return ALGORITHM_CATALOG["X25519MLKEM768"] if "X25519" in upper else ALGORITHM_CATALOG["ML-KEM"]
    if "ML-DSA" in upper or "MLDSA" in upper:
        return ALGORITHM_CATALOG["ML-DSA"]
    if "SLH-DSA" in upper or "SPHINCS" in upper:
        return ALGORITHM_CATALOG["SLH-DSA"]
    if "AES_256" in upper or "AES-256" in upper or "SYMMETRIC_DEFAULT" in upper:
        return ALGORITHM_CATALOG["AES-256"]
    if "AES_128" in upper or "AES-128" in upper:
        return ALGORITHM_CATALOG["AES-128"]
    if "RSA" in upper:
        bits_m = re.search(r"(\d{3,4})", upper)
        if bits_m and int(bits_m.group(1)) < 2048:
            return AlgorithmProfile(cleaned, "pke", "classically-broken", "ML-KEM / ML-DSA (immediate RSA <2048 retirement)")
        return AlgorithmProfile(cleaned, "pke", "quantum-vulnerable", "ML-KEM / ML-DSA")
    if any(tok in upper for tok in ("ECDSA", "SECP", "PRIME256", "NIST_P", "ECC_")):
        return AlgorithmProfile(cleaned, "signature", "quantum-vulnerable", "ML-DSA / ML-KEM")
    if "ED25519" in upper:
        return ALGORITHM_CATALOG["ED25519"]
    if "X25519" in upper:
        return ALGORITHM_CATALOG["X25519"]
    if "ECDH" in upper:
        return ALGORITHM_CATALOG["ECDH"]
    if "MD5" in upper:
        return ALGORITHM_CATALOG["MD5"]
    if "SHA1" in upper or "SHA-1" in upper:
        return ALGORITHM_CATALOG["SHA-1"]
    if "SHA256" in upper or "SHA-256" in upper:
        return ALGORITHM_CATALOG["SHA-256"]
    if "SHA384" in upper or "SHA-384" in upper:
        return ALGORITHM_CATALOG["SHA-384"]
    if "SHA512" in upper or "SHA-512" in upper:
        return ALGORITHM_CATALOG["SHA-512"]
    if "3DES" in upper or "DES-EDE3" in upper:
        return ALGORITHM_CATALOG["3DES"]
    if "RC4" in upper:
        return ALGORITHM_CATALOG["RC4"]
    if "TLSV1.3" in upper or "TLS_1_3" in upper or "TLS1.3" in upper:
        return ALGORITHM_CATALOG["TLSV1.3"]
    if "TLSV1.2" in upper or "TLS_1_2" in upper or "TLS1.2" in upper:
        return ALGORITHM_CATALOG["TLSV1.2"]
    if "TLSV1.1" in upper or "TLSV1.0" in upper or "TLSV1" in upper:
        return ALGORITHM_CATALOG["TLSV1"]

    return AlgorithmProfile(cleaned, "unknown", "unknown", "Manual cryptographic review required")


def stable_bom_ref(prefix: str, *parts: str) -> str:
    """Create a deterministic CycloneDX bom-ref identifier."""
    joined = "|".join(p.strip().lower() for p in parts if p)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}-{digest}"


def make_property(name: str, value: Any) -> dict[str, str]:
    """Build a CycloneDX name/value property dict."""
    return {"name": name, "value": str(value)}
