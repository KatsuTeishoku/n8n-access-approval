# Security & Secrets Checklist — Project 18 (v1.0.0)

All 9 live security gates are verified automatically by `python3 scripts/security-checklist.py` and saved to `benchmarks/security-checklist.json`:

| Gate | Control | Verification Method | Result |
|---|---|---|---|
| **SEC-01** | `.env` file restricted to owner (`0600`) | `stat.S_IMODE` check | **PASS** |
| **SEC-02** | Zero `0.0.0.0` / wildcard host port bindings | `docker ps` port inspection across all 4 containers | **PASS** |
| **SEC-03** | PostgreSQL 16 (`access-meta-pg`) internal-only | Zero host port mappings (`expose: 5432` only) | **PASS** |
| **SEC-04** | Unauthenticated WF-01 webhook & Hub API blocked | HTTP `401` without `X-Access-Token` | **PASS** |
| **SEC-05** | HMAC-SHA256 alert sink integrity | Forged `X-Signature-256` -> `401`; valid -> `200` | **PASS** |
| **SEC-06** | Separation of Duties (SoD) enforcement | Self-approval (`approver == requester`) -> `403` | **PASS** |
| **SEC-07** | Approval token tamper/forgery protection | Modified signature / unknown nonce -> `401` | **PASS** |
| **SEC-08** | Single-use approval token replay protection | Reusing consumed token -> `409 Conflict` | **PASS** |
| **SEC-09** | Grafana auth + zero leaked secrets in git | Grafana `/api/org` -> `401`; `scan-secrets.py` -> `0 hits` | **PASS** |
