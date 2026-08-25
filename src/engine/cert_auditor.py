from src.core.cert_model import CertificateSummary
from typing import Dict, Any

class CertAuditor:
    @staticmethod
    def audit_security(cert: CertificateSummary, cipher: str = "TLS_AES_256_GCM_SHA384") -> Dict[str, Any]:
        is_weak_cipher = "CBC" in cipher or "RC4" in cipher
        cipher_grade = "WEAK" if is_weak_cipher else "STRONG"
        key_status = "SECURE" if cert.is_rsa_key_secure() else "INADEQUATE_KEY_SIZE"
        return {"domain": cert.domain, "cipher_grade": cipher_grade, "key_status": key_status}
