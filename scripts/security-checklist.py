#!/usr/bin/env python3
"""9-point live security verification checklist for Project 18 (n8n Access Request Approval Flow)."""

from __future__ import annotations

import hashlib
import hmac
import json
import stat
import subprocess
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent


def dk() -> list[str]:
    if subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        return ["docker"]
    return ["sudo", "docker"]


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.strip().startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def main() -> None:
    env = load_env()
    hub = f"http://127.0.0.1:{env.get('HUB_HOST_PORT', '8108')}"
    n8n = env.get("N8N_WEBHOOK_BASE", f"http://127.0.0.1:{env.get('N8N_HOST_PORT', '5688')}")
    tok = env["ACCESS_API_TOKEN"]
    hmac_key = env["ACCESS_HMAC_SECRET"]
    hdr = {"X-Access-Token": tok}

    checks: list[dict[str, str]] = []

    def rec(cid: str, title: str, ok: bool, detail: str) -> None:
        checks.append({"id": cid, "title": title, "status": "PASS" if ok else "FAIL", "detail": detail})

    mode = stat.S_IMODE((ROOT / ".env").stat().st_mode)
    rec("SEC-01", ".env restricted to owner (0600)", mode == 0o600, f"mode={oct(mode)}")

    ps = subprocess.run(dk() + ["ps", "--format", "{{.Names}} {{.Ports}}"], capture_output=True, text=True, check=True).stdout
    relevant = [ln for ln in ps.splitlines() if any(n in ln for n in ("access-meta-pg", "access-approval-hub", "access-grafana", "access-n8n"))]
    bad_ports = [ln for ln in relevant if "0.0.0.0:" in ln or ":::" in ln]
    rec("SEC-02", "Zero 0.0.0.0 / wildcard host port bindings", len(bad_ports) == 0 and len(relevant) >= 3, f"checked {len(relevant)} containers")

    pg_ln = [ln for ln in relevant if "access-meta-pg" in ln]
    pg_internal = bool(pg_ln) and ("->" not in pg_ln[0])
    rec("SEC-03", "PostgreSQL 16 (access-meta-pg) exposes zero host ports", pg_internal, pg_ln[0] if pg_ln else "missing")

    r_wh = requests.post(f"{n8n}/webhook/access-request", json={}, timeout=10)
    r_api = requests.get(f"{hub}/api/policies", timeout=10)
    rec("SEC-04", "Unauthenticated WF-01 webhook & Hub API return 401", r_wh.status_code == 401 and r_api.status_code == 401, f"wf={r_wh.status_code}, api={r_api.status_code}")

    r_bad_hmac = requests.post(
        f"{hub}/api/alerts/hmac",
        data=b'{"alert_type":"forged","severity":"high"}',
        headers={"Content-Type": "application/json", "X-Signature-256": "sha256=" + "0" * 64},
        timeout=10,
    )
    valid_raw = b'{"alert_type":"sec_gate_probe","severity":"info","request_id":null}'
    valid_sig = "sha256=" + hmac.new(hmac_key.encode("utf-8"), valid_raw, hashlib.sha256).hexdigest()
    r_ok_hmac = requests.post(
        f"{hub}/api/alerts/hmac",
        data=valid_raw,
        headers={"Content-Type": "application/json", "X-Signature-256": valid_sig},
        timeout=10,
    )
    rec("SEC-05", "HMAC alert sink rejects forged signature (401) & accepts valid (200)", r_bad_hmac.status_code == 401 and r_ok_hmac.status_code == 200, f"bad={r_bad_hmac.status_code}, ok={r_ok_hmac.status_code}")

    tag = f"sec-{int(time.time())}"
    req = requests.post(
        f"{n8n}/webhook/access-request",
        headers=hdr,
        json={"requester_email": f"sec.{tag}@company.local", "requester_name": "Sec Gate", "resource_id": "github_repo_write", "ttl": "1h", "justification": f"Sec gate check {tag}"},
        timeout=10,
    ).json()
    r_sod = requests.post(
        f"{n8n}/webhook/access-decision",
        headers=hdr,
        json={"request_id": req["request_id"], "token": req["approval_token"]["token"], "decision": "approve", "approver_email": f"sec.{tag}@company.local"},
        timeout=10,
    )
    rec("SEC-06", "Separation of Duties blocks self-approval with 403", r_sod.status_code == 403, f"status={r_sod.status_code}")

    r_tamper = requests.post(
        f"{n8n}/webhook/access-decision",
        headers=hdr,
        json={"request_id": req["request_id"], "token": req["approval_token"]["token"][:-4] + "dead", "decision": "approve", "approver_email": "eng-manager@company.local"},
        timeout=10,
    )
    rec("SEC-07", "Tampered approval token rejected with 401", r_tamper.status_code == 401, f"status={r_tamper.status_code}")

    r_use1 = requests.post(
        f"{n8n}/webhook/access-decision",
        headers=hdr,
        json={"request_id": req["request_id"], "token": req["approval_token"]["token"], "decision": "approve", "approver_email": "eng-manager@company.local"},
        timeout=10,
    )
    r_use2 = requests.post(
        f"{n8n}/webhook/access-decision",
        headers=hdr,
        json={"request_id": req["request_id"], "token": req["approval_token"]["token"], "decision": "approve", "approver_email": "eng-manager@company.local"},
        timeout=10,
    )
    rec("SEC-08", "Single-use approval token replay blocked with 409", r_use1.status_code == 200 and r_use2.status_code == 409, f"first={r_use1.status_code}, replay={r_use2.status_code}")

    r_gf = requests.get(f"http://127.0.0.1:{env.get('GRAFANA_HOST_PORT', '3010')}/api/org", timeout=10)
    scan = subprocess.run(["python3", str(ROOT / "scripts" / "scan-secrets.py")], capture_output=True, text=True)
    rec("SEC-09", "Grafana requires auth (401) & git-tracked secret scan returns 0 hits", r_gf.status_code == 401 and scan.returncode == 0, f"grafana={r_gf.status_code}, scan_rc={scan.returncode}")

    passed = sum(1 for c in checks if c["status"] == "PASS")
    out = {"passed": passed, "total": len(checks), "checks": checks}
    (ROOT / "benchmarks" / "security-checklist.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    for c in checks:
        print(f"  [{c['status']}] {c['id']}: {c['title']} ({c['detail']})")
    print(f"[security-checklist.py] Summary: {passed}/{len(checks)} PASSED")
    if passed != len(checks):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
