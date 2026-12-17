"""Domain model for X.509 certificate metadata and TLS security findings."""
from __future__ import annotations

import datetime
from dataclasses import asdict, dataclass
from typing import List


@dataclass(frozen=True)
class CertFinding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    domain: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


class CertificateSummary:
    def __init__(
        self,
        domain: str,
        san_list: List[str],
        expiry_date: str,
        key_size: int = 2048,
        key_algorithm: str = "RSA",
        signature_algorithm: str = "SHA256",
        issuer: str = "Let's Encrypt R3",
        cipher_suite: str = "TLS_AES_256_GCM_SHA384",
    ) -> None:
        self.domain = domain
        self.san_list = san_list
        self.expiry_date = expiry_date
        self.key_size = int(key_size)
        self.key_algorithm = key_algorithm.upper()
        self.signature_algorithm = signature_algorithm.upper()
        self.issuer = issuer
        self.cipher_suite = cipher_suite

    def is_rsa_key_secure(self) -> bool:
        if self.key_algorithm == "ECDSA":
            return self.key_size >= 256
        return self.key_size >= 2048

    def days_until_expiry(self, reference_date: datetime.date | None = None) -> int:
        ref = reference_date or datetime.date.today()
        exp = datetime.date.fromisoformat(self.expiry_date[:10])
        return (exp - ref).days

    def matches_hostname(self, hostname: str) -> bool:
        host = hostname.lower().strip()
        for san in self.san_list:
            s = san.lower().strip()
            if s == host:
                return True
            if s.startswith("*.") and host.endswith(s[1:]) and host.count(".") == s.count("."):
                return True
        return False
