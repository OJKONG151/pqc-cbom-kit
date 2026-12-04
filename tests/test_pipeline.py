"""Automated test suite for pqc-cbom-kit."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from pqc_cbom.cli import main as cli_main
from pqc_cbom.diff import diff_cboms, render_diff_markdown
from pqc_cbom.normalizer import build_unified_cbom
from pqc_cbom.reporter import render_markdown_report
from pqc_cbom.sanitizer import sanitize_cbom
from pqc_cbom.scorer import score_cbom
import tls_pqc_probe

EXAMPLES = ROOT / "examples"


class TestPqcCbomKit(unittest.TestCase):
    def test_normalize_dedup_and_score_end_to_end(self) -> None:
        cbom = build_unified_cbom(
            project_name="Demo-Fintech",
            schema_version="1.6",
            semgrep_paths=[str(EXAMPLES / "sample-semgrep.json")],
            cdxgen_paths=[str(EXAMPLES / "sample-cdxgen.json")],
            tls_paths=[str(EXAMPLES / "sample-tls.json")],
            cloud_paths=[str(EXAMPLES / "sample-aws.json")],
        )
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        names = [c["name"] for c in cbom["components"]]
        # express (non-crypto library) should NOT be flagged; jsonwebtoken SHOULD be flagged
        self.assertIn("jsonwebtoken", names)
        self.assertNotIn("express", names)
        self.assertIn("MD5", names)
        self.assertIn("AES-256-GCM", names)

        findings = score_cbom(cbom, data_shelf_life="long")
        by_name = {f.name: f for f in findings}

        self.assertEqual(by_name["MD5"].risk_tier, "Critical")
        self.assertEqual(by_name["AES-256-GCM"].risk_tier, "Safe")
        self.assertEqual(by_name["jsonwebtoken"].risk_tier, "Medium")
        # Public edge uses X25519MLKEM768 (Safe), while origin falls back to X25519 (Critical + gap flag)
        origin_tls = by_name["TLSv1.3 (X25519) @ api.fintech-demo.example:443 [origin]"]
        self.assertEqual(origin_tls.risk_tier, "Critical")
        self.assertIn("CDN-TO-ORIGIN-PQC-GAP", origin_tls.flags)

        edge_cert = by_name["X.509 (rsaEncryption-2048) @ api.fintech-demo.example:443 [public_edge]"]
        self.assertIn("EXCEEDS-100-DAY-TLS-CAP-2027", edge_cert.flags)

    def test_sanitizer_strips_secrets_and_redacts_paths(self) -> None:
        cbom = build_unified_cbom(
            project_name="SecretTest",
            semgrep_paths=[str(EXAMPLES / "sample-semgrep.json")],
        )
        # Inject synthetic secrets into metadata/context to ensure scrubbing
        cbom["components"][0]["evidence"]["occurrences"][0]["additionalContext"] = (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY----- "
            "AKIAIOSFODNN7EXAMPLE"
        )
        sanitized = sanitize_cbom(cbom, redact_paths=True)
        serialized = json.dumps(sanitized)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", serialized)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", serialized)
        self.assertIn("[REDACTED_PRIVATE_KEY]", serialized)
        self.assertIn("[REDACTED_AWS_KEY_ID]", serialized)
        self.assertNotIn("src/auth/tokenService.ts", serialized)
        loc = sanitized["components"][0]["evidence"]["occurrences"][0]["location"]
        self.assertTrue(loc.startswith("redacted://"))
        self.assertTrue(loc.endswith(".ts"))

    def test_quarterly_diff_tracks_added_and_removed(self) -> None:
        old_cbom = build_unified_cbom(
            project_name="Demo",
            semgrep_paths=[str(EXAMPLES / "sample-semgrep.json")],
        )
        new_cbom = copy.deepcopy(old_cbom)
        # Remove MD5 (remediated) and add a new RSA component
        new_cbom["components"] = [c for c in new_cbom["components"] if c["name"] != "MD5"]
        new_cbom["components"].append(
            {
                "type": "cryptographic-asset",
                "name": "RSA-2048-Partner-Key",
                "bom-ref": "crypto-new-rsa",
                "properties": [{"name": "pqc:quantum_status", "value": "quantum-vulnerable"}],
            }
        )
        diff = diff_cboms(old_cbom, new_cbom)
        self.assertEqual(len(diff.removed), 1)
        self.assertEqual(diff.removed[0]["name"], "MD5")
        self.assertEqual(len(diff.added), 1)
        self.assertEqual(diff.added[0]["name"], "RSA-2048-Partner-Key")
        md = render_diff_markdown(diff)
        self.assertIn("Quarterly CBOM Diff Summary", md)
        self.assertIn("MD5", md)

    def test_reporter_fintech_and_govcon_profiles(self) -> None:
        cbom = build_unified_cbom(
            project_name="Demo-Corp",
            semgrep_paths=[str(EXAMPLES / "sample-semgrep.json")],
            tls_paths=[str(EXAMPLES / "sample-tls.json")],
        )
        md_fin = render_markdown_report(cbom, profile_name="fintech", partner_brand="Acme vCISO")
        self.assertIn("PCI DSS v4.0.1 Req. 12.3.3", md_fin)
        self.assertIn("Acme vCISO", md_fin)

        md_gov = render_markdown_report(cbom, profile_name="govcon")
        self.assertIn("NSA CNSA 2.0", md_gov)

    def test_tls_probe_parser_and_cdn_gap(self) -> None:
        sample_stdout = """
CONNECTED(00000005)
---
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : 0000
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Negotiated TLS1.3 group: X25519MLKEM768
"""
        parsed = tls_pqc_probe.parse_s_client_output(sample_stdout, "")
        self.assertEqual(parsed["tls_version"], "TLSv1.3")
        self.assertEqual(parsed["cipher"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(parsed["negotiated_group"], "X25519MLKEM768")
        self.assertTrue(parsed["pqc_hybrid_supported"])

        gap = tls_pqc_probe.assess_cdn_origin_gap(
            {"pqc_hybrid_supported": True},
            {"pqc_hybrid_supported": False},
        )
        self.assertTrue(gap["cdn_to_origin_pqc_gap"])

    def test_real_openssl_x509_cert_parsing(self) -> None:
        if not shutil.which("openssl"):
            self.skipTest("openssl binary not available")
        with tempfile.TemporaryDirectory() as tmp:
            key = os.path.join(tmp, "key.pem")
            cert = os.path.join(tmp, "cert.pem")
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    key,
                    "-out",
                    cert,
                    "-days",
                    "365",
                    "-nodes",
                    "-subj",
                    "/CN=api.test.local",
                ],
                check=True,
                capture_output=True,
            )
            pem = Path(cert).read_text(encoding="utf-8")
            parsed = tls_pqc_probe.inspect_pem_certificate(pem)
            self.assertEqual(parsed["public_key_bits"], 2048)
            self.assertEqual(parsed["validity_days"], 365.0)
            self.assertTrue(parsed["exceeds_100_day_cap"])

            ec_key = os.path.join(tmp, "ec_key.pem")
            ec_cert = os.path.join(tmp, "ec_cert.pem")
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-keyout",
                    ec_key,
                    "-out",
                    ec_cert,
                    "-days",
                    "90",
                    "-nodes",
                    "-subj",
                    "/CN=ec.test.local",
                ],
                check=True,
                capture_output=True,
            )
            ec_pem = Path(ec_cert).read_text(encoding="utf-8")
            ec_parsed = tls_pqc_probe.inspect_pem_certificate(ec_pem)
            self.assertEqual(ec_parsed["public_key_bits"], 256)
            self.assertIn("prime256v1", ec_parsed["public_key_algorithm"])
            self.assertFalse(ec_parsed["exceeds_100_day_cap"])

    def test_semgrep_requires_login_lines_uses_metadata_algorithm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sg_path = Path(tmp) / "semgrep.json"
            sg_path.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "check_id": "opt.pqc-cbom-kit.rules.semgrep.pqc-js-weak-hash-md5",
                                "path": "/target/lib/insecurity.ts",
                                "start": {"line": 41},
                                "extra": {
                                    "lines": "requires login",
                                    "metadata": {"pqc_category": "classical-weakness", "algorithm": "MD5"},
                                },
                            },
                            {
                                "check_id": "opt.pqc-cbom-kit.rules.semgrep.pqc-js-jwt-rsa-alg",
                                "path": "/target/lib/insecurity.ts",
                                "start": {"line": 54},
                                "extra": {
                                    "lines": "requires login",
                                    "metadata": {"pqc_category": "token-signature", "algorithm": "RS256"},
                                },
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cbom = build_unified_cbom("Offline-SG", semgrep_paths=[str(sg_path)])
            findings = {f.name: f for f in score_cbom(cbom)}
            self.assertIn("MD5", findings)
            self.assertEqual(findings["MD5"].risk_tier, "Critical")
            self.assertIn("RSA-PKCS1-SHA256", findings)
            self.assertEqual(findings["RSA-PKCS1-SHA256"].risk_tier, "Critical")

    def test_cli_full_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_p = str(Path(tmp) / "raw.json")
            clean_p = str(Path(tmp) / "clean.json")
            rep_p = str(Path(tmp) / "report.md")

            self.assertEqual(
                cli_main(
                    [
                        "normalize",
                        "--project-name",
                        "CLI-Test",
                        "--semgrep",
                        str(EXAMPLES / "sample-semgrep.json"),
                        "--tls",
                        str(EXAMPLES / "sample-tls.json"),
                        "-o",
                        raw_p,
                    ]
                ),
                0,
            )
            self.assertEqual(cli_main(["sanitize", "-i", raw_p, "--redact-paths", "-o", clean_p]), 0)
            self.assertEqual(cli_main(["report", "-i", clean_p, "--profile", "fintech", "-o", rep_p]), 0)
            report_text = Path(rep_p).read_text(encoding="utf-8")
            self.assertIn("PQC Readiness & Cryptographic Inventory Report — CLI-Test", report_text)


if __name__ == "__main__":
    unittest.main()
