# Project 18 — Live Benchmark Summary (v1.0.0)

- **20/20 (100%) Full Lifecycles** (5 low auto-approve, 5 medium 1-stage, 5 high 2-stage, 5 denied): E2E p50 **89.42 ms**, p95 **125.18 ms**, mean **87.63 ms**, throughput **11.41 lifecycles/s**
- **10/10 SHA-256 Idempotent Replays Blocked**: 0 duplicate requests/grants (p50 **45.0 ms**)
- **5/5 Token Security Attacks Blocked**: SoD self-approval (403), forged nonce (401), tampered signature (401), malformed token (401), single-use replay (409)
- **5/5 JIT Auto-Expirations Revoked**: 0 stale active grants, sweep completed in **104.92 ms**
- **5/5 SLA Escalations Triggered**: backup approvers notified via HMAC-SHA256 alerts in **107.56 ms**
- **Watchdog Outage & Recovery**: HTTP 503 outage detected in **49.58 ms**, HTTP 200 recovery in **84.75 ms**
- **Verified HMAC-SHA256 Alerts**: **250** (100% valid)
- **Live RAM Footprint**: **934.49 MiB** standalone (4 containers) / **231.99 MiB** Attach mode (3 containers) at **PHP 0/mo ($0)**
