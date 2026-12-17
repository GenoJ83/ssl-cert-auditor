"""CLI entrypoint (`cert-audit`) for auditing X.509 certificate inventories in shells and CI."""
from __future__ import annotations

import argparse
import datetime
import json
import sys

from src import __version__
from src.engine.cert_auditor import SEVERITY_RANK, CertAuditor
from src.parsers.cert_parser import CertParser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cert-audit", description="X.509 certificate bundle auditor & TLS posture CI gate")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--input", "-i", type=str, help="Path to JSON certificate inventory file")
    parser.add_argument("--min-days", type=int, default=30, help="Minimum days before expiry warning (default: 30)")
    parser.add_argument("--ref-date", type=str, default=None, help="Optional YYYY-MM-DD reference date for deterministic checks")
    parser.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-level", choices=["low", "medium", "high", "critical", "none"], default="high")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.input:
        print(f"[ssl-cert-auditor] v{__version__} ready. Pass --input <certs.json> to audit.")
        return 0

    ref_date = datetime.date.fromisoformat(args.ref_date) if args.ref_date else None
    certs = CertParser.parse_inventory_file(args.input)
    findings = CertAuditor.audit_bundle(certs, min_days_valid=args.min_days, reference_date=ref_date)
    fmt = "json" if args.json else args.format

    if fmt == "json":
        print(json.dumps({"file": args.input, "certificate_count": len(certs), "finding_count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    elif fmt == "sarif":
        print(json.dumps(CertAuditor.to_sarif(findings, args.input), indent=2))
    else:
        print(f"X.509 Certificate Audit ({args.input} — {len(certs)} certificates)")
        if not findings:
            print("  PASSED: 0 TLS/X.509 security issues found.")
        else:
            for f in findings:
                print(f"  [{f.severity:8s}] {f.rule_id} ({f.domain}) {f.message}")

    if args.fail_level != "none":
        min_rank = SEVERITY_RANK[args.fail_level.upper()]
        if any(SEVERITY_RANK[f.severity] >= min_rank for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
