from src.core.cert_model import CertificateSummary

class CertParser:
    @staticmethod
    def parse_mock_cert(domain: str, expiry_iso: str, key_bits: int = 2048) -> CertificateSummary:
        return CertificateSummary(domain=domain, san_list=[domain, f"www.{domain}"], expiry_date=expiry_iso, key_size=key_bits)
