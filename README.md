# SSL / X.509 Certificate Auditor

[![CI](https://github.com/GenoJ83/ssl-cert-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/ssl-cert-auditor/actions)
[![Release](https://img.shields.io/badge/release-v1.1.0-brightgreen)](https://github.com/GenoJ83/ssl-cert-auditor/releases/tag/v1.1.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency X.509 certificate & TLS posture auditor** designed for offline certificate inventory checks and CI security gates. Evaluates **expiry windows**, **RSA/ECDSA key lengths**, **deprecated SHA-1/MD5 signatures**, **weak CBC/RC4 cipher suites**, **Subject Alternative Name (SAN) coverage**, and **self-signed issuers**, with **SARIF 2.1.0** export.

---

## Table of Contents

- [Architecture & Audit Pipeline](#architecture--audit-pipeline)
- [Installation](#installation)
- [CLI Reference & Quickstart](#cli-reference--quickstart)
- [TLS & X.509 Rule Catalog (`SSL001`–`SSL007`)](#tls--x509-rule-catalog-ssl001ssl007)
- [Captured Audit Output](#captured-audit-output)
- [Project Structure](#project-structure)
- [Testing & CI Quality Gates](#testing--ci-quality-gates)
- [Contributing & Security](#contributing--security)

---

## Architecture & Audit Pipeline

```mermaid
flowchart LR
    Inv["Certificate Inventory JSON (examples/sample_certs.json)"] --> Parser["CertParser (src/parsers/cert_parser.py)"]
    Parser --> Model["CertificateSummary (RSA/ECDSA, SAN Wildcards, Expiry)"]
    Model --> Auditor["CertAuditor Rule Engine (SSL001–SSL007)"]
    Auditor --> Table["Terminal Report"]
    Auditor --> JSON["Structured JSON"]
    Auditor --> SARIF["SARIF 2.1.0 (GitHub Security)"]
    Auditor --> Gate["CI Exit Gate (--fail-level)"]
```

---

## Installation

```bash
git clone https://github.com/GenoJ83/ssl-cert-auditor.git
cd ssl-cert-auditor

pip install -e ".[dev]"
```

---

## CLI Reference & Quickstart

```bash
# Audit certificate inventory (exits 1 on HIGH/CRITICAL findings)
python -m src.cli --input examples/sample_certs.json --ref-date 2026-12-17

# JSON output with custom 60-day renewal window
python -m src.cli --input examples/sample_certs.json --min-days 60 --json --fail-level none

# Export SARIF 2.1.0 for GitHub Code Scanning
python -m src.cli --input examples/sample_certs.json --format sarif --fail-level none
```

| Flag | Default | Description |
|---|---|---|
| `--input`, `-i` | *(optional)* | Path to JSON certificate inventory file |
| `--min-days` | `30` | Days-remaining threshold for expiry warnings (`SSL002`) |
| `--ref-date` | today | Optional `YYYY-MM-DD` reference date for reproducible CI runs |
| `--format` | `table` | Output format: `table`, `json`, or `sarif` |
| `--json` | `False` | Shorthand for `--format json` |
| `--fail-level` | `high` | Exit `1` if findings reach `low`, `medium`, `high`, `critical`, or `none` |

---

## TLS & X.509 Rule Catalog (`SSL001`–`SSL007`)

| Rule ID | Severity | Check | Remediation |
|---|---|---|---|
| `SSL001` | `CRITICAL` | Certificate already expired | Renew and redeploy immediately |
| `SSL002` | `HIGH` | Certificate expires within `--min-days` window | Trigger ACME/PKI renewal |
| `SSL003` | `HIGH` | Key size below floor (`RSA < 2048` or `ECDSA < 256`) | Rotate to RSA ≥ 2048 or ECDSA P-256+ |
| `SSL004` | `CRITICAL` | Deprecated `SHA1` or `MD5` signature algorithm | Re-issue with SHA-256 / SHA-384 |
| `SSL005` | `HIGH` | Weak cipher (`CBC`, `RC4`, `3DES`, `NULL`, `EXPORT`) | Enforce TLS 1.2+/1.3 AEAD ciphers |
| `SSL006` | `HIGH` | Primary hostname missing from SAN / wildcard entries | Add primary domain to SAN extension |
| `SSL007` | `MEDIUM` | Self-signed certificate issuer | Replace with trusted CA certificate |

---

## Captured Audit Output

```text
X.509 Certificate Audit (examples/sample_certs.json — 2 certificates)
  [HIGH    ] SSL002 (legacy.example.com) Certificate expires in 8 day(s) (threshold: 30d)
  [HIGH    ] SSL003 (legacy.example.com) Weak RSA key size (1024 bits)
  [CRITICAL] SSL004 (legacy.example.com) Deprecated signature hash algorithm 'SHA1'
  [HIGH    ] SSL005 (legacy.example.com) Weak cipher suite 'TLS_RSA_WITH_AES_128_CBC_SHA' negotiated
  [HIGH    ] SSL006 (legacy.example.com) Primary domain 'legacy.example.com' is not covered by SAN list ['other.example.com']
  [MEDIUM  ] SSL007 (legacy.example.com) Self-signed certificate issuer 'self-signed'
```

---

## Project Structure

```text
ssl-cert-auditor/
├── .github/workflows/ci.yml              # Python 3.10–3.12 matrix (Ruff, Mypy, Pytest + Coverage)
├── examples/sample_certs.json            # Modern ECDSA cert + legacy vulnerable cert fixture
├── src/
│   ├── cli.py                            # `cert-audit` CLI entrypoint
│   ├── core/cert_model.py                # CertificateSummary, wildcard SAN matcher & CertFinding
│   ├── parsers/cert_parser.py            # Inventory & mock certificate parser
│   └── engine/cert_auditor.py            # SSL001–SSL007 rule engine & SARIF 2.1.0 exporter
├── tests/test_e2e_cert_auditor_cli.py    # Rule coverage, SARIF & CLI exit-gate tests
└── pyproject.toml
```

---

## Testing & CI Quality Gates

```bash
ruff check src/core/cert_model.py src/parsers/cert_parser.py src/engine/cert_auditor.py src/cli.py tests/test_e2e_cert_auditor_cli.py
mypy src/core/cert_model.py src/parsers/cert_parser.py src/engine/cert_auditor.py src/cli.py
PYTHONPATH=. pytest --cov=src/core --cov=src/parsers --cov=src/engine --cov-report=term-missing tests/
```

---

## Contributing & Security

- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy: [SECURITY.md](SECURITY.md)
- License: [MIT License](LICENSE)
