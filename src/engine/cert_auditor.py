"""X.509 certificate security rule engine (SSL001–SSL006) with SARIF 2.1.0 export."""
from __future__ import annotations

import datetime
from typing import Any, Dict, List

from src.core.cert_model import CertFinding, CertificateSummary

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "CBC", "NULL", "EXPORT", "MD5")


class CertAuditor:
    @staticmethod
    def audit_security(cert: CertificateSummary, cipher: str = "TLS_AES_256_GCM_SHA384") -> Dict[str, Any]:
        is_weak_cipher = "CBC" in cipher or "RC4" in cipher
        cipher_grade = "WEAK" if is_weak_cipher else "STRONG"
        key_status = "SECURE" if cert.is_rsa_key_secure() else "INADEQUATE_KEY_SIZE"
        return {"domain": cert.domain, "cipher_grade": cipher_grade, "key_status": key_status}

    @staticmethod
    def audit_bundle(
        certs: List[CertificateSummary],
        min_days_valid: int = 30,
        reference_date: datetime.date | None = None,
    ) -> List[CertFinding]:
        findings: List[CertFinding] = []
        for cert in certs:
            days = cert.days_until_expiry(reference_date=reference_date)
            if days < 0:
                findings.append(CertFinding("SSL001", "CRITICAL", cert.domain, f"Certificate expired {abs(days)} day(s) ago ({cert.expiry_date})", "Renew and redeploy certificate immediately."))
            elif days <= min_days_valid:
                findings.append(CertFinding("SSL002", "HIGH", cert.domain, f"Certificate expires in {days} day(s) (threshold: {min_days_valid}d)", "Trigger automated ACME/PKI renewal before expiry."))
            if not cert.is_rsa_key_secure():
                findings.append(CertFinding("SSL003", "HIGH", cert.domain, f"Weak {cert.key_algorithm} key size ({cert.key_size} bits)", "Rotate to RSA >= 2048-bit or ECDSA P-256+."))
            if "SHA1" in cert.signature_algorithm or "MD5" in cert.signature_algorithm:
                findings.append(CertFinding("SSL004", "CRITICAL", cert.domain, f"Deprecated signature hash algorithm '{cert.signature_algorithm}'", "Re-issue certificate signed with SHA-256 or SHA-384."))
            if any(tok in cert.cipher_suite.upper() for tok in WEAK_CIPHER_TOKENS):
                findings.append(CertFinding("SSL005", "HIGH", cert.domain, f"Weak cipher suite '{cert.cipher_suite}' negotiated", "Restrict TLS config to AEAD ciphers (AES-GCM / CHACHA20-POLY1305)."))
            if not cert.matches_hostname(cert.domain):
                findings.append(CertFinding("SSL006", "HIGH", cert.domain, f"Primary domain '{cert.domain}' is not covered by SAN list {cert.san_list}", "Include the primary hostname in Subject Alternative Names."))
            if cert.issuer.lower() == cert.domain.lower() or "self-signed" in cert.issuer.lower():
                findings.append(CertFinding("SSL007", "MEDIUM", cert.domain, f"Self-signed certificate issuer '{cert.issuer}'", "Replace with a trusted CA-issued certificate for production endpoints."))
        return findings

    @staticmethod
    def to_sarif(findings: List[CertFinding], target_file: str) -> dict[str, Any]:
        lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "ssl-cert-auditor", "version": "1.1.0"}},
                    "results": [
                        {
                            "ruleId": f.rule_id,
                            "level": lvl.get(f.severity, "warning"),
                            "message": {"text": f"[{f.domain}] {f.message} ({f.remediation})"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_file}}}],
                        }
                        for f in findings
                    ],
                }
            ],
        }
