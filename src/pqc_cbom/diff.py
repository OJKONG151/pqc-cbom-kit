"""Quarterly CBOM Diff engine for recurring compliance retainers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


def _index_components(cbom: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index CBOM components by stable key (bom-ref or normalized type+name)."""
    indexed: dict[str, dict[str, Any]] = {}
    for comp in cbom.get("components", []):
        key = comp.get("bom-ref") or f"{comp.get('type', '')}:{comp.get('name', '').lower()}"
        indexed[key] = comp
    return indexed


def _quantum_status(comp: dict[str, Any]) -> str:
    for prop in comp.get("properties", []):
        if prop.get("name") == "pqc:quantum_status":
            return str(prop.get("value", "unknown"))
    return "unknown"


def _occurrence_count(comp: dict[str, Any]) -> int:
    return len(comp.get("evidence", {}).get("occurrences", []))


@dataclass(frozen=True)
class DiffSummary:
    """Structured diff between two CBOM snapshots."""

    old_timestamp: str
    new_timestamp: str
    added: tuple[dict[str, Any], ...]
    removed: tuple[dict[str, Any], ...]
    changed: tuple[dict[str, Any], ...]
    net_vulnerable_delta: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_timestamp": self.old_timestamp,
            "new_timestamp": self.new_timestamp,
            "counts": {
                "added": len(self.added),
                "removed": len(self.removed),
                "changed": len(self.changed),
                "net_vulnerable_delta": self.net_vulnerable_delta,
            },
            "added": list(self.added),
            "removed": list(self.removed),
            "changed": list(self.changed),
        }


def _is_vulnerable(status: str) -> bool:
    return status in ("quantum-vulnerable", "classically-broken")


def diff_cboms(old_cbom: dict[str, Any], new_cbom: dict[str, Any]) -> DiffSummary:
    """Compare baseline CBOM against current CBOM and highlight new or remediated crypto debt."""
    old_map = _index_components(old_cbom)
    new_map = _index_components(new_cbom)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []

    for key, comp in new_map.items():
        if key not in old_map:
            added.append(
                {
                    "bom_ref": key,
                    "name": comp.get("name", "unknown"),
                    "quantum_status": _quantum_status(comp),
                    "occurrences": _occurrence_count(comp),
                }
            )
            continue

        prev = old_map[key]
        prev_status = _quantum_status(prev)
        curr_status = _quantum_status(comp)
        prev_occ = _occurrence_count(prev)
        curr_occ = _occurrence_count(comp)
        if prev_status != curr_status or prev_occ != curr_occ:
            changed.append(
                {
                    "bom_ref": key,
                    "name": comp.get("name", "unknown"),
                    "previous_status": prev_status,
                    "current_status": curr_status,
                    "previous_occurrences": prev_occ,
                    "current_occurrences": curr_occ,
                }
            )

    for key, comp in old_map.items():
        if key not in new_map:
            removed.append(
                {
                    "bom_ref": key,
                    "name": comp.get("name", "unknown"),
                    "quantum_status": _quantum_status(comp),
                    "occurrences": _occurrence_count(comp),
                }
            )

    old_vuln = sum(1 for c in old_map.values() if _is_vulnerable(_quantum_status(c)))
    new_vuln = sum(1 for c in new_map.values() if _is_vulnerable(_quantum_status(c)))

    return DiffSummary(
        old_timestamp=old_cbom.get("metadata", {}).get("timestamp", "unknown"),
        new_timestamp=new_cbom.get("metadata", {}).get("timestamp", "unknown"),
        added=tuple(sorted(added, key=lambda x: x["name"].lower())),
        removed=tuple(sorted(removed, key=lambda x: x["name"].lower())),
        changed=tuple(sorted(changed, key=lambda x: x["name"].lower())),
        net_vulnerable_delta=new_vuln - old_vuln,
    )


def render_diff_markdown(diff: DiffSummary) -> str:
    """Render a quarterly CBOM diff summary in Markdown for recurring vCISO reviews."""
    lines = [
        "# Quarterly CBOM Diff Summary",
        "",
        f"- **Baseline Snapshot:** `{diff.old_timestamp}`",
        f"- **Current Snapshot:** `{diff.new_timestamp}`",
        f"- **Added Assets:** {len(diff.added)}",
        f"- **Retired / Remediated Assets:** {len(diff.removed)}",
        f"- **Changed Assets:** {len(diff.changed)}",
        f"- **Net Quantum-Vulnerable / Broken Asset Delta:** {diff.net_vulnerable_delta:+d}",
        "",
    ]

    if diff.added:
        lines.extend(["## Newly Introduced Cryptographic Assets", "", "| Asset | Quantum Status | Occurrences |", "| :--- | :--- | ---: |"])
        for a in diff.added:
            lines.append(f"| `{a['name']}` | {a['quantum_status']} | {a['occurrences']} |")
        lines.append("")

    if diff.removed:
        lines.extend(["## Retired / Remediated Assets", "", "| Asset | Prior Status |", "| :--- | :--- |"])
        for r in diff.removed:
            lines.append(f"| `{r['name']}` | {r['quantum_status']} |")
        lines.append("")

    if diff.changed:
        lines.extend(["## Modified Assets", "", "| Asset | Status Change | Occurrences |", "| :--- | :--- | :--- |"])
        for c in diff.changed:
            lines.append(
                f"| `{c['name']}` | {c['previous_status']} -> {c['current_status']} | "
                f"{c['previous_occurrences']} -> {c['current_occurrences']} |"
            )
        lines.append("")

    return "\n".join(lines)
