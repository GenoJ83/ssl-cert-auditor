"""End-to-end tests for X.509 certificate security auditing, SAN matching, SARIF export, and CLI gates."""
from __future__ import annotations

import datetime
import json
import subprocess
import sys

from src.engine.cert_auditor import CertAuditor
from src.parsers.cert_parser import CertParser


def test_audits_sample_inventory_rules_ssl002_through_ssl007():
    certs = CertParser.parse_inventory_file("examples/sample_certs.json")
    findings = CertAuditor.audit_bundle(certs, min_days_valid=30, reference_date=datetime.date(2026, 12, 17))
    ids = {f.rule_id for f in findings}
    assert {"SSL002", "SSL003", "SSL004", "SSL005", "SSL006", "SSL007"}.issubset(ids)
    assert all(f.domain == "legacy.example.com" for f in findings)


def test_cert_audit_cli_json_sarif_and_exit_gate():
    p = subprocess.run(
        [sys.executable, "-m", "src.cli", "--input", "examples/sample_certs.json", "--ref-date", "2026-12-17", "--json"],
        capture_output=True, text=True,
    )
    assert p.returncode == 1
    data = json.loads(p.stdout)
    assert data["certificate_count"] == 2
    assert data["finding_count"] >= 6

    ps = subprocess.run(
        [sys.executable, "-m", "src.cli", "--input", "examples/sample_certs.json", "--ref-date", "2026-12-17", "--format", "sarif", "--fail-level", "none"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(ps.stdout)["version"] == "2.1.0"
