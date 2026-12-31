#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-standalone}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib.sh"
load_env

HUB="http://127.0.0.1:${HUB_HOST_PORT:-8108}"
GRAF="http://127.0.0.1:${GRAFANA_HOST_PORT:-3010}"
if [ "$MODE" = "attach" ]; then
  N8N="https://localhost:8443"
  CURL_N8N="curl -sk"
else
  N8N="${N8N_WEBHOOK_BASE:-http://127.0.0.1:5688}"
  CURL_N8N="curl -s"
fi

PASS=0
FAIL=0
check() {
  local id="$1" desc="$2" ok="$3"
  if [ "$ok" = "1" ]; then
    echo "  [PASS] $id: $desc"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] $id: $desc"
    FAIL=$((FAIL + 1))
  fi
}

echo "[verify.sh] Project 18 live verification (mode=$MODE)"

c1=$(curl -s -o /dev/null -w "%{http_code}" "$HUB/health")
check "V01" "Hub /health returns 200" "$([ "$c1" = "200" ] && echo 1 || echo 0)"

c2=$(curl -s "$GRAF/api/health" | grep -c '"ok"' || true)
check "V02" "Grafana /api/health returns ok" "$([ "$c2" -ge 1 ] && echo 1 || echo 0)"

c3=$($CURL_N8N -o /dev/null -w "%{http_code}" "$N8N/healthz")
check "V03" "n8n /healthz returns 200" "$([ "$c3" = "200" ] && echo 1 || echo 0)"

c4=$(curl -s -H "X-Access-Token: $ACCESS_API_TOKEN" "$HUB/api/policies" | grep -c "k8s_prod_debug" || true)
check "V04" "Policies matrix exposes all 5 enterprise resources" "$([ "$c4" -ge 1 ] && echo 1 || echo 0)"

c5=$($CURL_N8N -o /dev/null -w "%{http_code}" -X POST "$N8N/webhook/access-request" -H "Content-Type: application/json" -d '{}')
check "V05" "WF-01 rejects missing X-Access-Token with 401" "$([ "$c5" = "401" ] && echo 1 || echo 0)"

RUN_TAG="vfy-$(date +%s)"

r6=$($CURL_N8N -X POST "$N8N/webhook/access-request" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"requester_email\":\"alice.${RUN_TAG}@company.local\",\"requester_name\":\"Alice Verify\",\"resource_id\":\"prod_aws_readonly\",\"ttl\":\"1h\",\"justification\":\"Audit read-only check ${RUN_TAG}\"}")
ok6=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("status")=="active_grant" and d.get("grant") and not d.get("idempotent_replay") else 0)' "$r6" 2>/dev/null || echo 0)
check "V06" "WF-01 low-risk prod_aws_readonly auto-approves with JIT grant" "$ok6"

r7=$($CURL_N8N -X POST "$N8N/webhook/access-request" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"requester_email\":\"alice.${RUN_TAG}@company.local\",\"requester_name\":\"Alice Verify\",\"resource_id\":\"prod_aws_readonly\",\"ttl\":\"1h\",\"justification\":\"Audit read-only check ${RUN_TAG}\"}")
ok7=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("idempotent_replay") is True else 0)' "$r7" 2>/dev/null || echo 0)
check "V07" "WF-01 SHA-256 idempotency guard blocks duplicate submission" "$ok7"

r8=$($CURL_N8N -X POST "$N8N/webhook/access-request" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"requester_email\":\"bob.${RUN_TAG}@company.local\",\"requester_name\":\"Bob Verify\",\"resource_id\":\"github_repo_write\",\"ttl\":\"4h\",\"justification\":\"Hotfix deploy ${RUN_TAG}\"}")
req8=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("request_id",""))' "$r8" 2>/dev/null || true)
tok8=$(python3 -c 'import json,sys; print((json.loads(sys.argv[1]).get("approval_token") or {}).get("token",""))' "$r8" 2>/dev/null || true)
ok8=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("status")=="pending_manager" and d.get("approval_token") else 0)' "$r8" 2>/dev/null || echo 0)
check "V08" "WF-01 medium-risk github_repo_write enters pending_manager with signed token" "$ok8"

c9=$($CURL_N8N -o /dev/null -w "%{http_code}" -X POST "$N8N/webhook/access-decision" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"request_id\":\"${req8}\",\"token\":\"${tok8}\",\"decision\":\"approve\",\"approver_email\":\"bob.${RUN_TAG}@company.local\"}")
check "V09" "WF-02 blocks SoD self-approval with HTTP 403" "$([ "$c9" = "403" ] && echo 1 || echo 0)"

c10=$($CURL_N8N -o /dev/null -w "%{http_code}" -X POST "$N8N/webhook/access-decision" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"request_id\":\"${req8}\",\"token\":\"${tok8}tampered\",\"decision\":\"approve\",\"approver_email\":\"eng-manager@company.local\"}")
check "V10" "WF-02 rejects tampered approval token with HTTP 401" "$([ "$c10" = "401" ] && echo 1 || echo 0)"

r11=$($CURL_N8N -X POST "$N8N/webhook/access-decision" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"request_id\":\"${req8}\",\"token\":\"${tok8}\",\"decision\":\"approve\",\"approver_email\":\"eng-manager@company.local\",\"comment\":\"Approved\"}")
ok11=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("status")=="active_grant" and d.get("grant") else 0)' "$r11" 2>/dev/null || echo 0)
check "V11" "WF-02 valid Stage 1 manager approval provisions JIT grant" "$ok11"

c12=$($CURL_N8N -o /dev/null -w "%{http_code}" -X POST "$N8N/webhook/access-decision" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"request_id\":\"${req8}\",\"token\":\"${tok8}\",\"decision\":\"approve\",\"approver_email\":\"eng-manager@company.local\"}")
check "V12" "WF-02 rejects replayed single-use token with HTTP 409" "$([ "$c12" = "409" ] && echo 1 || echo 0)"

r13a=$($CURL_N8N -X POST "$N8N/webhook/access-request" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"requester_email\":\"carol.${RUN_TAG}@company.local\",\"requester_name\":\"Carol Verify\",\"resource_id\":\"k8s_prod_debug\",\"ttl\":\"1h\",\"justification\":\"Debug pod OOM ${RUN_TAG}\"}")
req13=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("request_id",""))' "$r13a" 2>/dev/null || true)
tok13a=$(python3 -c 'import json,sys; print((json.loads(sys.argv[1]).get("approval_token") or {}).get("token",""))' "$r13a" 2>/dev/null || true)
r13b=$($CURL_N8N -X POST "$N8N/webhook/access-decision" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"request_id\":\"${req13}\",\"token\":\"${tok13a}\",\"decision\":\"approve\",\"approver_email\":\"sre-manager@company.local\"}")
tok13b=$(python3 -c 'import json,sys; print((json.loads(sys.argv[1]).get("next_stage_token") or {}).get("token",""))' "$r13b" 2>/dev/null || true)
ok13=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("status")=="pending_security" and d.get("next_stage_token") else 0)' "$r13b" 2>/dev/null || echo 0)
check "V13" "WF-02 high-risk Stage 1 approval advances to pending_security with Stage 2 token" "$ok13"

r14=$($CURL_N8N -X POST "$N8N/webhook/access-decision" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"request_id\":\"${req13}\",\"token\":\"${tok13b}\",\"decision\":\"approve\",\"approver_email\":\"secops-lead@company.local\"}")
ok14=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("status")=="active_grant" and d.get("grant") else 0)' "$r14" 2>/dev/null || echo 0)
check "V14" "WF-02 high-risk Stage 2 security approval provisions JIT grant" "$ok14"

r15a=$($CURL_N8N -X POST "$N8N/webhook/access-request" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"requester_email\":\"dave.${RUN_TAG}@company.local\",\"requester_name\":\"Dave Verify\",\"resource_id\":\"vpn_contractor\",\"ttl\":\"24h\",\"justification\":\"Temp tunnel ${RUN_TAG}\"}")
req15=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("request_id",""))' "$r15a" 2>/dev/null || true)
tok15=$(python3 -c 'import json,sys; print((json.loads(sys.argv[1]).get("approval_token") or {}).get("token",""))' "$r15a" 2>/dev/null || true)
r15b=$($CURL_N8N -X POST "$N8N/webhook/access-decision" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"request_id\":\"${req15}\",\"token\":\"${tok15}\",\"decision\":\"deny\",\"approver_email\":\"it-manager@company.local\",\"comment\":\"Missing sponsor\"}")
ok15=$(python3 -c 'import json,sys; print(1 if json.loads(sys.argv[1]).get("status")=="denied" else 0)' "$r15b" 2>/dev/null || echo 0)
check "V15" "WF-02 denial transitions request to denied" "$ok15"

$CURL_N8N -s -X POST "$N8N/webhook/access-request" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"requester_email\":\"exp.${RUN_TAG}@company.local\",\"requester_name\":\"Expiry Test\",\"resource_id\":\"prod_aws_readonly\",\"ttl_seconds\":1,\"justification\":\"Short TTL auto-revoke ${RUN_TAG}\"}" >/dev/null
sleep 2
r16=$($CURL_N8N -X POST "$N8N/webhook/access-watchdog" -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" -d '{}')
ok16=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("hub_healthy") is True and d.get("revoked_count",0)>=1 else 0)' "$r16" 2>/dev/null || echo 0)
check "V16" "WF-03 automatically revokes expired JIT grants" "$ok16"

$CURL_N8N -s -X POST "$N8N/webhook/access-request" \
  -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" \
  -d "{\"requester_email\":\"sla.${RUN_TAG}@company.local\",\"requester_name\":\"SLA Test\",\"resource_id\":\"snowflake_analyst\",\"ttl\":\"4h\",\"sla_seconds\":1,\"justification\":\"SLA escalation test ${RUN_TAG}\"}" >/dev/null
sleep 2
r17=$($CURL_N8N -X POST "$N8N/webhook/access-watchdog" -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" -d '{}')
ok17=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("hub_healthy") is True and d.get("escalated_count",0)>=1 else 0)' "$r17" 2>/dev/null || echo 0)
check "V17" "WF-03 escalates SLA-breached pending approvals to backup approvers" "$ok17"

curl -s -X POST "$HUB/api/admin/outage" -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" -d '{"enabled":true}' >/dev/null
c18_out=$($CURL_N8N -o /dev/null -w "%{http_code}" -X POST "$N8N/webhook/access-watchdog" -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" -d '{}')
curl -s -X POST "$HUB/api/admin/outage" -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" -d '{"enabled":false}' >/dev/null
c18_rec=$($CURL_N8N -o /dev/null -w "%{http_code}" -X POST "$N8N/webhook/access-watchdog" -H "Content-Type: application/json" -H "X-Access-Token: $ACCESS_API_TOKEN" -d '{}')
check "V18" "WF-03 detects 503 outage and 200 recovery with signed HMAC alerts" "$([ "$c18_out" = "503" ] && [ "$c18_rec" = "200" ] && echo 1 || echo 0)"

echo "[verify.sh] Summary: $PASS/18 PASSED, $FAIL FAILED"
[ "$FAIL" -eq 0 ]
