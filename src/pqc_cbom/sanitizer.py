"""Pre-export sanitizer to scrub private keys, secrets, and optional internal paths."""

from __future__ import annotations

import copy
import hashlib
import re
from typing import Any

# Patterns stripped unconditionally before CBOM artifacts leave client environments.
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
)


def scrub_text(text: str) -> str:
    """Redact private key blocks and credential tokens from any string."""
    cleaned = text
    for pattern, replacement in SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def anonymize_path(path: str) -> str:
    """Deterministically hash a file path while preserving file extension for language context."""
    ext = ""
    if "." in path.rsplit("/", 1)[-1]:
        ext = "." + path.rsplit(".", 1)[-1]
    digest = hashlib.sha256(path.encode("utf-8")).hexdigest()[:12]
    return f"redacted://{digest}{ext}"


def _walk_and_scrub(obj: Any, redact_paths: bool) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if redact_paths and k == "location" and isinstance(v, str):
                out[k] = anonymize_path(scrub_text(v))
            else:
                out[k] = _walk_and_scrub(v, redact_paths)
        return out
    if isinstance(obj, list):
        return [_walk_and_scrub(item, redact_paths) for item in obj]
    if isinstance(obj, str):
        return scrub_text(obj)
    return obj


def sanitize_cbom(cbom: dict[str, Any], redact_paths: bool = False) -> dict[str, Any]:
    """Return a deep-copied, scrubbed CBOM safe for external transmission."""
    sanitized = _walk_and_scrub(copy.deepcopy(cbom), redact_paths=redact_paths)
    meta = sanitized.setdefault("metadata", {})
    props = meta.setdefault("properties", [])
    props.append({"name": "pqc:sanitized", "value": "true"})
    props.append({"name": "pqc:paths_redacted", "value": str(redact_paths).lower()})
    return sanitized
