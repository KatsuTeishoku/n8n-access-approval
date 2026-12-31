# Changelog

All notable changes to **Project 18 — n8n Access Request Approval Flow** are documented in this file.

## [1.0.0] - 2026-12-22

### Fixed (2026-12-23)
- PDF report: Windows commands now print in full. `build-pdf.py` had dropped some backslashes and letters.
- `bootstrap.sh` and `bootstrap.ps1` now wait for `/healthz/readiness`, so the import and owner setup no longer race the first n8n database migration.
- `record-demo.py` now signs in with the owner password from `.env`.
- Added `.gitattributes` so Windows clones keep LF line endings in the shell scripts.
- The `bootstrap.ps1` changes are syntax-checked only, because PowerShell 7 is not installed on this PC.

### Verified on Windows 11 (2026-12-23)
- `verify.sh` passed 18/18 from a fresh standalone setup (n8n 3.5.8, Docker Desktop, mock data): `benchmarks/verify-windows-standalone-2026-12-23-0112.txt`.

### Added
- **Risk-Tiered Access Request Intake (`WF-01`)**: Webhook `POST /webhook/access-request` handling 5 enterprise resources (`prod_aws_readonly`, `github_repo_write`, `vpn_contractor`, `snowflake_analyst`, `k8s_prod_debug`) across 3 risk tiers (`low` auto-approve, `medium` 1-stage manager approval, `high` 2-stage manager + security approval) with configurable JIT TTLs (`1h`, `4h`, `24h`, `7d`, plus second-level test TTLs) and SHA-256 idempotency deduplication.
- **Cryptographically Signed Single-Use Approval Tokens (`WF-02`)**: Webhook `POST /webhook/access-decision` with HMAC-SHA256 signed single-use tokens (`token_nonce`, `stage`, `expires_at`), constant-time signature verification, Separation of Duties (SoD) self-approval rejection (`403`), tamper/forgery rejection (`401`), and replay rejection (`409`).
- **JIT Provisioning, Auto-Revocation, SLA Escalation & Watchdog (`WF-03`)**: Automated Just-in-Time grant provisioning upon final approval, automatic expiry revocation sweep (`revoked_expired`), pending-approval SLA escalation to backup approvers with `X-Signature-256` HMAC-SHA256 alerts, and hub health watchdog for `503` outage / `200` recovery detection.
- **Immutable PostgreSQL 16 Audit Trail & Telemetry**: Internal-only Postgres 16 (`access-meta-pg`, zero host ports) storing `access_requests`, `approval_tokens`, `active_grants`, `audit_events`, and `alert_sink_events`, paired with a monochrome-friendly Control UI (`127.0.0.1:8108`) and Grafana `access-approval-overview` dashboard (`127.0.0.1:3010`).
- **Cross-Platform Automation & Documentation**: Dual-mode (`standalone` / `attach`) Bash and PowerShell 7 bootstrap & verification scripts, 9-point live security checklist, secret scanner, quantified benchmark suite, Playwright demo (`MP4` + `GIF` + 3 screenshots), monochrome SVG workflow diagram, and 12-page A4 formal PDF documentation.
