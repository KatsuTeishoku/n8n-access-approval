# Project 18 — n8n Access Request Approval Flow (`v1.0.0`)

Enterprise **Just-in-Time (JIT) Access Request Approval & Auto-Revocation Platform** powered by **n8n**, **FastAPI**, internal-only **PostgreSQL 16**, and **Grafana**.

![n8n Access Request Approval Workflow Diagram](docs/diagrams/n8n-access-approval-workflow.svg)

## Key Capabilities
- **Risk-Tiered Access Request Intake (`WF-01`)**: Supports 5 enterprise resources (`prod_aws_readonly`, `github_repo_write`, `vpn_contractor`, `snowflake_analyst`, `k8s_prod_debug`) across 3 risk tiers (`low` auto-approve, `medium` 1-stage manager approval, `high` 2-stage manager + security approval) with configurable JIT TTLs (`1h`, `4h`, `24h`, `7d`, plus second-level test TTLs) and SHA-256 idempotency deduplication.
- **Cryptographically Signed Single-Use Tokens (`WF-02`)**: Issues HMAC-SHA256 signed single-use tokens (`token_nonce`, `stage`, `expires_at`) with constant-time verification, Separation of Duties self-approval blocking (`403`), tamper/forgery rejection (`401`), and single-use replay rejection (`409`).
- **JIT Auto-Revocation, SLA Escalation & Health Watchdog (`WF-03`)**: Automatically revokes expired JIT grants (`0` stale active grants), escalates SLA-breached pending approvals to backup approvers, and detects hub HTTP `503` outages / `200` recoveries via pure-JS RFC 2104 `X-Signature-256` HMAC-SHA256 alerts.
- **Control UI & Telemetry**: Monochrome-friendly Control UI (`http://127.0.0.1:8108/`) with one-click signed Approve/Deny and live TTL countdown, backed by internal-only PostgreSQL 16 (`access-meta-pg`, zero host ports) and Grafana `access-approval-overview` (`http://127.0.0.1:3010/`).

## Prerequisites
| Dependency | Version / Requirement | Purpose |
|---|---|---|
| **Windows 11 (or Linux/macOS)** | Windows 11 22H2+ with WSL2 | Host OS |
| **Docker Desktop** | 4.30+ (Docker Engine 26+, Compose v2) | Runs PostgreSQL 16, FastAPI Hub, Grafana, and n8n |
| **PowerShell 7** (`pwsh`) or **Bash** | PowerShell 7.4+ / GNU Bash 5+ | Runs `bootstrap` and `verify` scripts |
| **Python 3** | 3.11+ (`requests`, optional `playwright`) | Runs benchmarks, security checklist, secret scan, demo |
| **Git & curl** | Standard CLI | Version control and webhook testing |

## Step-by-Step Quickstart (Windows 11 + Docker Desktop + Self-Hosted n8n)

### Option A: Standalone Mode (Self-Contained Stack — Recommended)
1. **Start Docker Desktop** on Windows 11 and confirm `docker info` succeeds in PowerShell 7.
2. **Clone and bootstrap**:
   ```powershell
   git clone <repo-url> n8n-access-approval
   cd n8n-access-approval
   pwsh -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -Mode standalone
   ```
   *(On Linux/macOS: `./scripts/bootstrap.sh standalone`)*
   This generates `.env` with cryptographically random secrets, builds `access-approval-hub`, launches all 4 containers bound strictly to `127.0.0.1`, initializes n8n, and imports + publishes `WF-01`, `WF-02`, and `WF-03`.
3. **Verify live end-to-end**:
   ```powershell
   pwsh -ExecutionPolicy Bypass -File .\scripts\verify.ps1 -Mode standalone
   ```
   *(On Linux/macOS: `./scripts/verify.sh standalone` — 18/18 checks)*
4. **Open the interfaces**:
   - **Control UI**: `http://127.0.0.1:8108/`
   - **Grafana Dashboard**: `http://127.0.0.1:3010/d/access-approval-overview`
   - **n8n Editor**: `http://127.0.0.1:5688/`

### Option B: Attach Mode (Reuse Existing Project 1 Self-Hosted n8n at `https://localhost:8443`)
```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -Mode attach
pwsh -ExecutionPolicy Bypass -File .\scripts\verify.ps1 -Mode attach
```
Attach mode skips `access-n8n`, connects your existing `n8n` container to `access_net`, and reduces RAM from **934.49 MiB** to **231.99 MiB**.

## Resource Risk-Tier & JIT Policy Matrix
| Resource ID | Adapter | Risk Tier | Approval Stages | Default / Max TTL | SLA Escalation |
|---|---|---|---|---|---|
| `prod_aws_readonly` | `aws_iam` | **Low** | 0 (Auto-Approve) | `4h` / `24h` | 60 min |
| `github_repo_write` | `github` | **Medium** | 1 (Manager) | `4h` / `24h` | 30 min |
| `vpn_contractor` | `vpn_gateway` | **Medium** | 1 (Manager) | `24h` / `7d` | 30 min |
| `snowflake_analyst` | `snowflake` | **High** | 2 (Manager + Security) | `4h` / `24h` | 15 min |
| `k8s_prod_debug` | `kubernetes` | **High** | 2 (Manager + Security) | `1h` / `4h` | 15 min |

## Quantified Live Verification & Benchmark Results
| Metric | Verified Result |
|---|---|
| Bash Live Verification (`verify.sh`) | **18/18 PASSED** |
| PowerShell 7 Verification (`verify.ps1`) | **9/9 PASSED** (`0` PSScriptAnalyzer findings) |
| Live Security Gates (`security-checklist.py`) | **9/9 PASSED** (`0` secret-scan hits) |
| Full Lifecycles (Low/Med/High/Denied) | **20/20 (100%)** — p50 **89.42 ms**, p95 **125.18 ms**, **11.41 lifecycles/s** |
| SHA-256 Idempotent Replays Blocked | **10/10 (100%)** — `0` duplicate grants (p50 **45.0 ms**) |
| Token Security Attacks Blocked | **5/5 (100%)** — SoD `403`, forged/tampered/malformed `401`, replay `409` |
| JIT Auto-Expirations Revoked | **5/5 (100%)** — `0` stale active grants (**104.92 ms** sweep) |
| SLA Escalations Triggered | **5/5 (100%)** — backup approver HMAC alerts (**107.56 ms** sweep) |
| Watchdog Outage & Recovery | HTTP `503` detected (**49.58 ms**), HTTP `200` recovery (**84.75 ms**) |
| Verified HMAC-SHA256 Alerts | **250** (`100%` valid signatures) |

## Hardware Footprint & Cost Table
| Mode | Containers | Measured Live RAM | Monthly Cloud Cost |
|---|---|---|---|
| **Standalone** | `access-meta-pg`, `access-approval-hub`, `access-grafana`, `access-n8n` | **934.49 MiB** | **PHP 0/mo ($0)** |
| **Attach** | `access-meta-pg`, `access-approval-hub`, `access-grafana` | **231.99 MiB** | **PHP 0/mo ($0)** |

## Security, Troubleshooting & Limitations
- **Security & Secrets Checklist**: See [`docs/SECURITY-CHECKLIST.md`](docs/SECURITY-CHECKLIST.md).
- **Troubleshooting & FAQ**: See [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md).
- **Honest Untested Limitations**:
  1. Target provisioning adapters run in deterministic `mock` mode locally; live AWS IAM STS, GitHub Org API, Snowflake RBAC, Kubernetes ClusterRoleBinding, and VPN gateway API calls require real tenant credentials (`CONNECTOR_MODE=live`).
  2. Single-node PostgreSQL 16 without HA failover or external KMS key rotation for `ACCESS_HMAC_SECRET`.
  3. Webhooks bind strictly to `127.0.0.1` over HTTP for local security; production internet-facing deployments require a TLS reverse proxy (Caddy/Nginx) and OIDC SSO in front of the Control UI.

## Portfolio Demo & Documentation
- **Playwright Demo**: [`demo/demo.mp4`](demo/demo.mp4) and [`demo/demo.gif`](demo/demo.gif)
- **Formal 12-Page PDF Documentation**: [`docs/n8n-Access-Approval-Documentation.pdf`](docs/n8n-Access-Approval-Documentation.pdf)
- **Version & Changelog**: `v1.0.0` — see [`CHANGELOG.md`](CHANGELOG.md) and [`LICENSE`](LICENSE) (MIT).
