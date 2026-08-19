from typing import List
import datetime

class CertificateSummary:
    def __init__(self, domain: str, san_list: List[str], expiry_date: str, key_size: int = 2048):
        self.domain = domain
        self.san_list = san_list
        self.expiry_date = expiry_date
        self.key_size = key_size

    def is_rsa_key_secure(self) -> bool:
        return self.key_size >= 2048
