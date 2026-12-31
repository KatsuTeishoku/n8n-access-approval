# Troubleshooting & FAQ — Project 18 (v1.0.0)

### 1. Port conflict on 8108, 3010, or 5688
Edit `HUB_HOST_PORT`, `GRAFANA_HOST_PORT`, or `N8N_HOST_PORT` in `.env` and re-run `./scripts/bootstrap.sh standalone`.

### 2. n8n returns 404 on `/webhook/access-request` right after restart
Wait 3–5 seconds after `docker restart access-n8n` so n8n finishes registering published webhooks from SQLite.

### 3. PowerShell says execution policy blocks `bootstrap.ps1`
Run with `pwsh -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -Mode standalone`.

### 4. Why does `WF-03` use pure-JS HMAC-SHA256 instead of `require('crypto')`?
Recent `n8nio/n8n:latest` task-runner sandboxes block `require('crypto')` by default (`DisallowedModuleError`). A self-contained RFC 2104 pure-JS implementation guarantees `WF-03` runs identically in both Standalone and Attach modes without modifying n8n's container environment.

### 5. How do I switch from mock connectors to live IAM/cloud APIs?
Set `CONNECTOR_MODE=live` in `.env`, populate the target API credentials (`AWS_IAM_ROLE_ARN`, `GITHUB_TOKEN`, `VPN_API_TOKEN`, `SNOWFLAKE_TOKEN`, `K8S_SERVICE_TOKEN`), and extend `provision_jit_grant` / `sweep_expired_grants` in `access-approval-hub/app.py` with your provider SDK calls.
