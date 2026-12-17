"""JSON inventory and mock certificate parser for offline & CI TLS posture audits."""
from __future__ import annotations

import json
import pathlib
from typing import List

from src.core.cert_model import CertificateSummary


class CertParser:
    @staticmethod
    def parse_mock_cert(domain: str, expiry_iso: str, key_bits: int = 2048) -> CertificateSummary:
        return CertificateSummary(domain=domain, san_list=[domain, f"www.{domain}"], expiry_date=expiry_iso, key_size=key_bits)

    @staticmethod
    def parse_inventory_file(path: str | pathlib.Path) -> List[CertificateSummary]:
        records = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        out: List[CertificateSummary] = []
        for r in records:
            out.append(CertificateSummary(
                domain=r["domain"],
                san_list=list(r.get("san_list", [r["domain"]])),
                expiry_date=r["expiry_date"],
                key_size=int(r.get("key_size", 2048)),
                key_algorithm=str(r.get("key_algorithm", "RSA")),
                signature_algorithm=str(r.get("signature_algorithm", "SHA256")),
                issuer=str(r.get("issuer", "Unknown CA")),
                cipher_suite=str(r.get("cipher_suite", "TLS_AES_256_GCM_SHA384")),
            ))
        return out
