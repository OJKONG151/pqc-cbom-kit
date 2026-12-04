"""Unified CLI entrypoint for pqc-cbom-kit."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import sys
from typing import Any

from .diff import diff_cboms, render_diff_markdown
from .normalizer import build_unified_cbom
from .reporter import render_markdown_report
from .sanitizer import sanitize_cbom
from .scorer import score_cbom


def _read_json(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_output(text: str, out_path: str) -> None:
    if out_path == "-":
        print(text)
    else:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqc-cbom",
        description="Zero-egress PQC discovery, CycloneDX CBOM normalizer, sanitizer, HNDL scorer, and diff CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # normalize
    p_norm = sub.add_parser("normalize", help="Merge Semgrep, CBOMkit, cdxgen, TLS, and cloud outputs into one CBOM.")
    p_norm.add_argument("--project-name", required=True, help="Target application or environment name.")
    p_norm.add_argument("--schema-version", default="1.6", choices=("1.6", "1.7"), help="CycloneDX schema version.")
    p_norm.add_argument("--semgrep", action="append", default=[], help="Semgrep JSON file (repeatable).")
    p_norm.add_argument("--cbomkit", action="append", default=[], help="CBOMkit CycloneDX JSON file (repeatable).")
    p_norm.add_argument("--cdxgen", action="append", default=[], help="OWASP cdxgen BOM JSON file (repeatable).")
    p_norm.add_argument("--tls", action="append", default=[], help="TLS probe JSON file (repeatable).")
    p_norm.add_argument("--cloud", action="append", default=[], help="Cloud inventory JSON file (repeatable).")
    p_norm.add_argument("--output", "-o", default="-", help="Output CBOM path (default: stdout).")

    # sanitize
    p_san = sub.add_parser("sanitize", help="Scrub private keys, tokens, and optional file paths before export.")
    p_san.add_argument("--input", "-i", required=True, help="Input CBOM JSON path.")
    p_san.add_argument("--output", "-o", default="-", help="Output sanitized CBOM JSON path.")
    p_san.add_argument("--redact-paths", action="store_true", help="Deterministically hash file path locations.")

    # score
    p_score = sub.add_parser("score", help="Score a CBOM with the HNDL risk matrix.")
    p_score.add_argument("--input", "-i", required=True, help="Input CBOM JSON path.")
    p_score.add_argument("--shelf-life", default="long", choices=("ephemeral", "medium", "long"))
    p_score.add_argument("--output", "-o", default="-", help="Output JSON path.")

    # diff
    p_diff = sub.add_parser("diff", help="Compute a quarterly CBOM diff between baseline and current snapshots.")
    p_diff.add_argument("--old", required=True, help="Baseline CBOM JSON path.")
    p_diff.add_argument("--new", required=True, help="Current CBOM JSON path.")
    p_diff.add_argument("--format", default="markdown", choices=("markdown", "json"))
    p_diff.add_argument("--output", "-o", default="-", help="Output path.")

    # report
    p_rep = sub.add_parser("report", help="Render a white-label Markdown compliance & HNDL report.")
    p_rep.add_argument("--input", "-i", required=True, help="Input CBOM JSON path.")
    p_rep.add_argument("--profile", default="fintech", choices=("fintech", "govcon"))
    p_rep.add_argument("--shelf-life", default="long", choices=("ephemeral", "medium", "long"))
    p_rep.add_argument("--partner-brand", default="[Partner Security Advisory]")
    p_rep.add_argument("--output", "-o", default="-", help="Output Markdown path.")

    args = parser.parse_args(argv)

    if args.command == "normalize":
        cbom = build_unified_cbom(
            project_name=args.project_name,
            schema_version=args.schema_version,
            semgrep_paths=args.semgrep,
            cbomkit_paths=args.cbomkit,
            cdxgen_paths=args.cdxgen,
            tls_paths=args.tls,
            cloud_paths=args.cloud,
        )
        _write_output(json.dumps(cbom, indent=2), args.output)
        return 0

    if args.command == "sanitize":
        cbom = _read_json(args.input)
        cleaned = sanitize_cbom(cbom, redact_paths=args.redact_paths)
        _write_output(json.dumps(cleaned, indent=2), args.output)
        return 0

    if args.command == "score":
        cbom = _read_json(args.input)
        findings = [asdict(f) for f in score_cbom(cbom, data_shelf_life=args.shelf_life)]
        _write_output(json.dumps({"findings": findings}, indent=2), args.output)
        return 0

    if args.command == "diff":
        diff = diff_cboms(_read_json(args.old), _read_json(args.new))
        out = render_diff_markdown(diff) if args.format == "markdown" else json.dumps(diff.to_dict(), indent=2)
        _write_output(out, args.output)
        return 0

    if args.command == "report":
        cbom = _read_json(args.input)
        md = render_markdown_report(
            cbom,
            profile_name=args.profile,
            data_shelf_life=args.shelf_life,
            partner_brand=args.partner_brand,
        )
        _write_output(md, args.output)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
