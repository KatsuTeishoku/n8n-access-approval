"""Project 18: n8n Access Request Approval Flow — FastAPI Hub, JIT Provisioner, Control UI & HMAC Alert Sink."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

APP_VERSION = os.getenv("PROJECT_VERSION", "1.0.0")
CONNECTOR_MODE = os.getenv("CONNECTOR_MODE", "mock")
PG_HOST = os.getenv("META_PG_HOST", "access-meta-pg")
PG_PORT = int(os.getenv("META_PG_PORT", "5432"))
PG_DB = os.getenv("META_PG_DB", "access_meta")
PG_USER = os.getenv("META_PG_USER", "access_admin")
PG_PASSWORD = os.getenv("META_PG_PASSWORD", "")
API_TOKEN = os.getenv("ACCESS_API_TOKEN", "")
HMAC_SECRET = os.getenv("ACCESS_HMAC_SECRET", "")
APPROVAL_TOKEN_TTL_MIN = int(os.getenv("APPROVAL_TOKEN_TTL_MINUTES", "120"))
DEFAULT_SLA_MIN = int(os.getenv("DEFAULT_SLA_ESCALATION_MINUTES", "30"))
POLICIES_PATH = Path(os.getenv("POLICIES_PATH", "/app/config/access-policies.json"))

app = FastAPI(title="n8n Access Request Approval Hub", version=APP_VERSION)

_OUTAGE_SIMULATED = False


def load_policies() -> dict[str, Any]:
    return json.loads(POLICIES_PATH.read_text(encoding="utf-8"))


def db_conn() -> psycopg.Connection[Any]:
    return psycopg.connect(
        host=PG_HOST,
        port=PG_PORT,
        dbname=PG_DB,
        user=PG_USER,
        password=PG_PASSWORD,
        autocommit=False,
    )


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def require_api_token(x_access_token: str | None) -> None:
    if not API_TOKEN or not x_access_token or not hmac.compare_digest(x_access_token, API_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Access-Token")


def sign_approval_token(nonce: str, request_id: str, stage: int, expires_iso: str) -> str:
    msg = f"{nonce}|{request_id}|{stage}|{expires_iso}".encode("utf-8")
    return hmac.new(HMAC_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def sign_hmac_payload(raw_bytes: bytes) -> str:
    return "sha256=" + hmac.new(HMAC_SECRET.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()


def compute_idempotency_key(requester_email: str, resource_id: str, justification: str) -> str:
    just_hash = hashlib.sha256(justification.strip().encode("utf-8")).hexdigest()
    material = f"{requester_email.strip().lower()}|{resource_id.strip()}|{just_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def log_audit(
    cur: psycopg.Cursor[Any],
    *,
    request_id: str | None,
    actor_email: str,
    event_type: str,
    risk_tier: str | None = None,
    resource_id: str | None = None,
    http_status: int = 200,
    details: dict[str, Any] | None = None,
) -> None:
    cur.execute(
        """
        INSERT INTO audit_events (event_id, request_id, actor_email, event_type, risk_tier, resource_id, http_status, details)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
        """,
        (
            f"AUD-{secrets.token_hex(6).upper()}",
            request_id,
            actor_email,
            event_type,
            risk_tier,
            resource_id,
            http_status,
            json.dumps(details or {}),
        ),
    )


def record_signed_alert(
    cur: psycopg.Cursor[Any],
    *,
    alert_type: str,
    severity: str,
    request_id: str | None,
    payload: dict[str, Any],
) -> str:
    body_obj = {
        "alert_type": alert_type,
        "severity": severity,
        "request_id": request_id,
        "timestamp": utcnow().isoformat(),
        **payload,
    }
    raw = json.dumps(body_obj, sort_keys=True).encode("utf-8")
    sig = sign_hmac_payload(raw)
    cur.execute(
        """
        INSERT INTO alert_sink_events (alert_type, severity, request_id, signature_valid, signature_header, payload)
        VALUES (%s, %s, %s, TRUE, %s, %s::jsonb)
        """,
        (alert_type, severity, request_id, sig, json.dumps(body_obj)),
    )
    return sig


def mint_stage_token(
    cur: psycopg.Cursor[Any],
    *,
    request_id: str,
    stage: int,
    stage_role: str,
    expected_approver: str,
) -> dict[str, Any]:
    nonce = f"tok_{secrets.token_hex(12)}"
    exp = (utcnow() + timedelta(minutes=APPROVAL_TOKEN_TTL_MIN)).replace(microsecond=0)
    exp_iso = exp.isoformat()
    sig = sign_approval_token(nonce, request_id, stage, exp_iso)
    cur.execute(
        """
        INSERT INTO approval_tokens (token_nonce, request_id, stage, stage_role, expected_approver, signature_hex, expires_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (nonce, request_id, stage, stage_role, expected_approver, sig, exp),
    )
    return {
        "token": f"{nonce}.{sig}",
        "token_nonce": nonce,
        "stage": stage,
        "stage_role": stage_role,
        "expected_approver": expected_approver,
        "expires_at": exp_iso,
    }


def provision_jit_grant(
    cur: psycopg.Cursor[Any],
    *,
    request_id: str,
    requester_email: str,
    resource_id: str,
    resource_cfg: dict[str, Any],
    ttl_seconds: int,
    actor_email: str,
) -> dict[str, Any]:
    grant_id = f"GRT-{secrets.token_hex(5).upper()}"
    adapter = resource_cfg["adapter"]
    entitlement = resource_cfg["entitlement"]
    provider_ref = f"{adapter}:{CONNECTOR_MODE}:{secrets.token_hex(4)}"
    now = utcnow()
    expires_at = now + timedelta(seconds=ttl_seconds)

    cur.execute(
        """
        INSERT INTO active_grants (
            grant_id, request_id, requester_email, resource_id, adapter, entitlement, provider_ref, status, granted_at, expires_at
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, 'active', %s, %s)
        """,
        (grant_id, request_id, requester_email, resource_id, adapter, entitlement, provider_ref, now, expires_at),
    )
    log_audit(
        cur,
        request_id=request_id,
        actor_email=actor_email,
        event_type="jit_grant_provisioned",
        risk_tier=resource_cfg["risk_tier"],
        resource_id=resource_id,
        http_status=200,
        details={
            "grant_id": grant_id,
            "adapter": adapter,
            "entitlement": entitlement,
            "provider_ref": provider_ref,
            "ttl_seconds": ttl_seconds,
            "expires_at": expires_at.isoformat(),
        },
    )
    return {
        "grant_id": grant_id,
        "request_id": request_id,
        "requester_email": requester_email,
        "resource_id": resource_id,
        "adapter": adapter,
        "entitlement": entitlement,
        "provider_ref": provider_ref,
        "status": "active",
        "granted_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
    }


def resolve_ttl(ttl: str | None, ttl_seconds: int | None, policies: dict[str, Any], default_ttl: str) -> tuple[str, int]:
    presets = policies["allowed_ttl_presets"]
    if ttl_seconds is not None:
        if ttl_seconds < policies["min_test_ttl_seconds"] or ttl_seconds > policies["max_ttl_seconds"]:
            raise HTTPException(status_code=422, detail="ttl_seconds out of range")
        return f"{ttl_seconds}s", int(ttl_seconds)
    chosen = (ttl or default_ttl).strip().lower()
    if chosen in presets:
        return chosen, int(presets[chosen])
    if chosen.endswith("s") and chosen[:-1].isdigit():
        sec = int(chosen[:-1])
        if policies["min_test_ttl_seconds"] <= sec <= policies["max_ttl_seconds"]:
            return chosen, sec
    raise HTTPException(status_code=422, detail=f"Unsupported TTL {chosen}")


class AccessRequestIn(BaseModel):
    requester_email: str = Field(..., min_length=5)
    requester_name: str = Field(..., min_length=2)
    department: str = Field(default="Engineering")
    resource_id: str = Field(..., min_length=2)
    ttl: str | None = Field(default=None)
    ttl_seconds: int | None = Field(default=None)
    justification: str = Field(..., min_length=4)
    ticket_ref: str = Field(default="")
    sla_seconds: int | None = Field(default=None)


class DecisionIn(BaseModel):
    request_id: str = Field(..., min_length=4)
    token: str = Field(..., min_length=10)
    decision: str = Field(..., pattern="^(approve|deny)$")
    approver_email: str = Field(..., min_length=5)
    comment: str = Field(default="")


class OutageIn(BaseModel):
    enabled: bool


@app.get("/health")
def health() -> JSONResponse:
    if _OUTAGE_SIMULATED:
        return JSONResponse(status_code=503, content={"status": "degraded", "reason": "simulated_outage"})
    try:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
    except Exception as exc:
        return JSONResponse(status_code=503, content={"status": "error", "detail": str(exc)})
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "service": "access-approval-hub",
            "version": APP_VERSION,
            "connector_mode": CONNECTOR_MODE,
        },
    )


@app.get("/api/policies")
def get_policies(x_access_token: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_token(x_access_token)
    return load_policies()


@app.post("/api/admin/outage")
def set_outage(body: OutageIn, x_access_token: str | None = Header(default=None)) -> dict[str, Any]:
    global _OUTAGE_SIMULATED
    require_api_token(x_access_token)
    _OUTAGE_SIMULATED = body.enabled
    return {"outage_simulated": _OUTAGE_SIMULATED}


@app.post("/api/requests")
def create_access_request(body: AccessRequestIn, x_access_token: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_token(x_access_token)
    policies = load_policies()
    res_cfg = policies["resources"].get(body.resource_id)
    if not res_cfg:
        raise HTTPException(status_code=422, detail=f"Unknown resource_id {body.resource_id}")

    risk_tier = res_cfg["risk_tier"]
    tier_cfg = policies["risk_tiers"][risk_tier]
    ttl_label, ttl_seconds = resolve_ttl(body.ttl, body.ttl_seconds, policies, res_cfg["default_ttl"])
    idem_key = compute_idempotency_key(body.requester_email, body.resource_id, body.justification)

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT request_id, status, risk_tier, resource_id, ttl_label, ttl_seconds, current_stage, stages_required
                FROM access_requests
                WHERE idempotency_key = %s
                """,
                (idem_key,),
            )
            existing = cur.fetchone()
            if existing:
                req_id = existing[0]
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email=body.requester_email,
                    event_type="idempotent_replay_blocked",
                    risk_tier=existing[2],
                    resource_id=existing[3],
                    http_status=200,
                    details={"idempotency_key": idem_key},
                )
                conn.commit()
                return {
                    "idempotent_replay": True,
                    "request_id": req_id,
                    "status": existing[1],
                    "risk_tier": existing[2],
                    "resource_id": existing[3],
                    "ttl_label": existing[4],
                    "ttl_seconds": existing[5],
                    "current_stage": existing[6],
                    "stages_required": existing[7],
                }

            req_id = f"REQ-{utcnow().strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
            now = utcnow()
            sla_delta = timedelta(seconds=body.sla_seconds) if body.sla_seconds is not None else timedelta(minutes=res_cfg.get("sla_minutes", DEFAULT_SLA_MIN))
            sla_due = now + sla_delta

            if tier_cfg["auto_approve"]:
                status = "active_grant"
                current_stage = 0
                stages_required = 0
            else:
                status = "pending_manager"
                current_stage = 1
                stages_required = int(tier_cfg["stages_required"])

            cur.execute(
                """
                INSERT INTO access_requests (
                    request_id, idempotency_key, requester_email, requester_name, department,
                    resource_id, resource_name, adapter, risk_tier, ttl_label, ttl_seconds,
                    justification, ticket_ref, status, stages_required, current_stage,
                    stage1_approver, stage2_approver, backup_approver, sla_due_at
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    req_id,
                    idem_key,
                    body.requester_email.strip().lower(),
                    body.requester_name.strip(),
                    body.department.strip(),
                    body.resource_id,
                    res_cfg["display_name"],
                    res_cfg["adapter"],
                    risk_tier,
                    ttl_label,
                    ttl_seconds,
                    body.justification.strip(),
                    body.ticket_ref.strip(),
                    status,
                    stages_required,
                    current_stage,
                    res_cfg["stage1_approver"],
                    res_cfg["stage2_approver"],
                    res_cfg["backup_approver"],
                    sla_due,
                ),
            )
            log_audit(
                cur,
                request_id=req_id,
                actor_email=body.requester_email.strip().lower(),
                event_type="request_created",
                risk_tier=risk_tier,
                resource_id=body.resource_id,
                http_status=201,
                details={"ttl_label": ttl_label, "ttl_seconds": ttl_seconds, "status": status},
            )

            grant_info = None
            token_info = None
            if tier_cfg["auto_approve"]:
                grant_info = provision_jit_grant(
                    cur,
                    request_id=req_id,
                    requester_email=body.requester_email.strip().lower(),
                    resource_id=body.resource_id,
                    resource_cfg=res_cfg,
                    ttl_seconds=ttl_seconds,
                    actor_email="policy-engine@company.local",
                )
                record_signed_alert(
                    cur,
                    alert_type="access_auto_approved",
                    severity="info",
                    request_id=req_id,
                    payload={
                        "requester_email": body.requester_email.strip().lower(),
                        "resource_id": body.resource_id,
                        "risk_tier": risk_tier,
                        "grant_id": grant_info["grant_id"],
                        "expires_at": grant_info["expires_at"],
                    },
                )
            else:
                token_info = mint_stage_token(
                    cur,
                    request_id=req_id,
                    stage=1,
                    stage_role="manager",
                    expected_approver=res_cfg["stage1_approver"],
                )
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email="approval-engine@company.local",
                    event_type="token_minted",
                    risk_tier=risk_tier,
                    resource_id=body.resource_id,
                    http_status=200,
                    details={"stage": 1, "stage_role": "manager", "token_nonce": token_info["token_nonce"]},
                )
                record_signed_alert(
                    cur,
                    alert_type="approval_requested",
                    severity="medium" if risk_tier == "medium" else "high",
                    request_id=req_id,
                    payload={
                        "requester_email": body.requester_email.strip().lower(),
                        "resource_id": body.resource_id,
                        "risk_tier": risk_tier,
                        "stage": 1,
                        "approver": res_cfg["stage1_approver"],
                    },
                )

            conn.commit()
            return {
                "idempotent_replay": False,
                "request_id": req_id,
                "status": status,
                "risk_tier": risk_tier,
                "resource_id": body.resource_id,
                "resource_name": res_cfg["display_name"],
                "ttl_label": ttl_label,
                "ttl_seconds": ttl_seconds,
                "stages_required": stages_required,
                "current_stage": current_stage,
                "sla_due_at": sla_due.isoformat(),
                "approval_token": token_info,
                "grant": grant_info,
            }


def _process_decision(body: DecisionIn) -> dict[str, Any]:
    policies = load_policies()
    parts = body.token.strip().split(".")
    if len(parts) != 2:
        with db_conn() as conn:
            with conn.cursor() as cur:
                log_audit(
                    cur,
                    request_id=body.request_id,
                    actor_email=body.approver_email,
                    event_type="token_tamper_rejected",
                    http_status=401,
                    details={"reason": "malformed_token_format"},
                )
                conn.commit()
        raise HTTPException(status_code=401, detail="Malformed approval token")

    nonce, provided_sig = parts
    approver = body.approver_email.strip().lower()

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT t.token_nonce, t.request_id, t.stage, t.stage_role, t.expected_approver,
                       t.signature_hex, t.expires_at, t.used,
                       r.requester_email, r.resource_id, r.risk_tier, r.ttl_seconds,
                       r.stages_required, r.status, r.stage2_approver
                FROM approval_tokens t
                JOIN access_requests r ON r.request_id = t.request_id
                WHERE t.token_nonce = %s
                """,
                (nonce,),
            )
            row = cur.fetchone()
            if not row or row[1] != body.request_id:
                log_audit(
                    cur,
                    request_id=body.request_id,
                    actor_email=approver,
                    event_type="token_tamper_rejected",
                    http_status=401,
                    details={"reason": "unknown_nonce_or_request_mismatch", "token_nonce": nonce},
                )
                conn.commit()
                raise HTTPException(status_code=401, detail="Invalid or forged approval token")

            (
                _,
                req_id,
                stage,
                stage_role,
                expected_approver,
                stored_sig,
                expires_at,
                used,
                requester_email,
                resource_id,
                risk_tier,
                ttl_seconds,
                stages_required,
                req_status,
                stage2_approver,
            ) = row

            exp_iso = expires_at.astimezone(timezone.utc).replace(microsecond=0).isoformat()
            recomputed_sig = sign_approval_token(nonce, req_id, stage, exp_iso)
            sig_ok = hmac.compare_digest(provided_sig, stored_sig) and hmac.compare_digest(provided_sig, recomputed_sig)
            if not sig_ok:
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email=approver,
                    event_type="token_tamper_rejected",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=401,
                    details={"reason": "hmac_signature_mismatch", "stage": stage},
                )
                conn.commit()
                raise HTTPException(status_code=401, detail="Token HMAC signature verification failed")

            if expires_at <= utcnow():
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email=approver,
                    event_type="token_expired_rejected",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=401,
                    details={"reason": "token_expired", "stage": stage},
                )
                conn.commit()
                raise HTTPException(status_code=401, detail="Approval token has expired")

            if used:
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email=approver,
                    event_type="token_replay_rejected",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=409,
                    details={"reason": "single_use_token_already_consumed", "token_nonce": nonce},
                )
                conn.commit()
                raise HTTPException(status_code=409, detail="Single-use approval token has already been used")

            if approver == requester_email.strip().lower():
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email=approver,
                    event_type="sod_self_approval_blocked",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=403,
                    details={"reason": "separation_of_duties_violation", "requester_email": requester_email},
                )
                conn.commit()
                raise HTTPException(status_code=403, detail="Separation of Duties violation: requester cannot approve own request")

            now = utcnow()
            cur.execute(
                """
                UPDATE approval_tokens
                SET used = TRUE, used_at = %s, used_by = %s, used_decision = %s
                WHERE token_nonce = %s
                """,
                (now, approver, body.decision, nonce),
            )

            if body.decision == "deny":
                cur.execute(
                    """
                    UPDATE access_requests
                    SET status = 'denied', denial_reason = %s, updated_at = %s,
                        stage1_decided_by = CASE WHEN %s = 1 THEN %s ELSE stage1_decided_by END,
                        stage1_decided_at = CASE WHEN %s = 1 THEN %s ELSE stage1_decided_at END,
                        stage2_decided_by = CASE WHEN %s = 2 THEN %s ELSE stage2_decided_by END,
                        stage2_decided_at = CASE WHEN %s = 2 THEN %s ELSE stage2_decided_at END
                    WHERE request_id = %s
                    """,
                    (body.comment or "Denied by approver", now, stage, approver, stage, now, stage, approver, stage, now, req_id),
                )
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email=approver,
                    event_type="request_denied",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=200,
                    details={"stage": stage, "stage_role": stage_role, "comment": body.comment},
                )
                record_signed_alert(
                    cur,
                    alert_type="access_denied",
                    severity="warning",
                    request_id=req_id,
                    payload={"approver": approver, "stage": stage, "resource_id": resource_id, "comment": body.comment},
                )
                conn.commit()
                return {
                    "request_id": req_id,
                    "status": "denied",
                    "stage": stage,
                    "decided_by": approver,
                    "decision": "deny",
                }

            if stage == 1 and stages_required == 2:
                cur.execute(
                    """
                    UPDATE access_requests
                    SET status = 'pending_security', current_stage = 2,
                        stage1_decided_by = %s, stage1_decided_at = %s, updated_at = %s
                    WHERE request_id = %s
                    """,
                    (approver, now, now, req_id),
                )
                next_tok = mint_stage_token(
                    cur,
                    request_id=req_id,
                    stage=2,
                    stage_role="security",
                    expected_approver=stage2_approver or "secops-lead@company.local",
                )
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email=approver,
                    event_type="stage1_approved",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=200,
                    details={"next_stage": 2, "next_token_nonce": next_tok["token_nonce"]},
                )
                record_signed_alert(
                    cur,
                    alert_type="stage2_approval_requested",
                    severity="high",
                    request_id=req_id,
                    payload={"stage1_approver": approver, "stage2_approver": next_tok["expected_approver"], "resource_id": resource_id},
                )
                conn.commit()
                return {
                    "request_id": req_id,
                    "status": "pending_security",
                    "stage": 1,
                    "decided_by": approver,
                    "decision": "approve",
                    "next_stage_token": next_tok,
                }

            res_cfg = policies["resources"][resource_id]
            if stage == 1:
                cur.execute(
                    """
                    UPDATE access_requests
                    SET status = 'active_grant', stage1_decided_by = %s, stage1_decided_at = %s, updated_at = %s
                    WHERE request_id = %s
                    """,
                    (approver, now, now, req_id),
                )
            else:
                cur.execute(
                    """
                    UPDATE access_requests
                    SET status = 'active_grant', stage2_decided_by = %s, stage2_decided_at = %s, updated_at = %s
                    WHERE request_id = %s
                    """,
                    (approver, now, now, req_id),
                )

            grant_info = provision_jit_grant(
                cur,
                request_id=req_id,
                requester_email=requester_email,
                resource_id=resource_id,
                resource_cfg=res_cfg,
                ttl_seconds=ttl_seconds,
                actor_email=approver,
            )
            record_signed_alert(
                cur,
                alert_type="jit_grant_provisioned",
                severity="info",
                request_id=req_id,
                payload={
                    "approver": approver,
                    "requester_email": requester_email,
                    "resource_id": resource_id,
                    "grant_id": grant_info["grant_id"],
                    "expires_at": grant_info["expires_at"],
                },
            )
            conn.commit()
            return {
                "request_id": req_id,
                "status": "active_grant",
                "stage": stage,
                "decided_by": approver,
                "decision": "approve",
                "grant": grant_info,
            }


@app.post("/api/decisions")
def submit_decision(body: DecisionIn, x_access_token: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_token(x_access_token)
    return _process_decision(body)


@app.post("/ui/decision")
def submit_ui_decision(body: DecisionIn) -> dict[str, Any]:
    return _process_decision(body)


@app.post("/api/sweeps/expiry")
def sweep_expired_grants(x_access_token: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_token(x_access_token)
    now = utcnow()
    revoked: list[dict[str, Any]] = []
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT g.grant_id, g.request_id, g.requester_email, g.resource_id, g.adapter, g.entitlement, r.risk_tier
                FROM active_grants g
                JOIN access_requests r ON r.request_id = g.request_id
                WHERE g.status = 'active' AND g.expires_at <= %s
                ORDER BY g.expires_at ASC
                """,
                (now,),
            )
            rows = cur.fetchall()
            for grant_id, req_id, requester_email, resource_id, adapter, entitlement, risk_tier in rows:
                cur.execute(
                    """
                    UPDATE active_grants
                    SET status = 'revoked_expired', revoked_at = %s, revoke_reason = 'jit_ttl_expired'
                    WHERE grant_id = %s
                    """,
                    (now, grant_id),
                )
                cur.execute(
                    """
                    UPDATE access_requests
                    SET status = 'revoked_expired', updated_at = %s
                    WHERE request_id = %s AND status = 'active_grant'
                    """,
                    (now, req_id),
                )
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email="jit-revoker@company.local",
                    event_type="jit_grant_auto_revoked",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=200,
                    details={"grant_id": grant_id, "adapter": adapter, "entitlement": entitlement},
                )
                record_signed_alert(
                    cur,
                    alert_type="jit_grant_expired",
                    severity="info",
                    request_id=req_id,
                    payload={"grant_id": grant_id, "requester_email": requester_email, "resource_id": resource_id, "adapter": adapter},
                )
                revoked.append(
                    {
                        "grant_id": grant_id,
                        "request_id": req_id,
                        "requester_email": requester_email,
                        "resource_id": resource_id,
                        "adapter": adapter,
                        "revoked_at": now.isoformat(),
                    }
                )
            conn.commit()
    return {"revoked_count": len(revoked), "revoked_grants": revoked, "swept_at": now.isoformat()}


@app.post("/api/sweeps/sla")
def sweep_sla_escalations(x_access_token: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_token(x_access_token)
    now = utcnow()
    escalated: list[dict[str, Any]] = []
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT request_id, requester_email, resource_id, risk_tier, status, backup_approver, sla_due_at
                FROM access_requests
                WHERE status IN ('pending_manager', 'pending_security')
                  AND sla_escalated = FALSE
                  AND sla_due_at <= %s
                ORDER BY sla_due_at ASC
                """,
                (now,),
            )
            rows = cur.fetchall()
            for req_id, requester_email, resource_id, risk_tier, status, backup_approver, sla_due_at in rows:
                cur.execute(
                    """
                    UPDATE access_requests
                    SET sla_escalated = TRUE, sla_escalated_at = %s, updated_at = %s
                    WHERE request_id = %s
                    """,
                    (now, now, req_id),
                )
                log_audit(
                    cur,
                    request_id=req_id,
                    actor_email="sla-watchdog@company.local",
                    event_type="sla_escalated",
                    risk_tier=risk_tier,
                    resource_id=resource_id,
                    http_status=200,
                    details={"backup_approver": backup_approver, "status": status, "sla_due_at": sla_due_at.isoformat()},
                )
                record_signed_alert(
                    cur,
                    alert_type="sla_breach_escalated",
                    severity="warning",
                    request_id=req_id,
                    payload={
                        "requester_email": requester_email,
                        "resource_id": resource_id,
                        "risk_tier": risk_tier,
                        "status": status,
                        "backup_approver": backup_approver,
                    },
                )
                escalated.append(
                    {
                        "request_id": req_id,
                        "resource_id": resource_id,
                        "risk_tier": risk_tier,
                        "backup_approver": backup_approver,
                        "escalated_at": now.isoformat(),
                    }
                )
            conn.commit()
    return {"escalated_count": len(escalated), "escalated_requests": escalated, "swept_at": now.isoformat()}


@app.post("/api/alerts/hmac")
async def ingest_hmac_alert(request: Request, x_signature_256: str | None = Header(default=None)) -> dict[str, Any]:
    raw = await request.body()
    expected = sign_hmac_payload(raw)
    if not x_signature_256 or not hmac.compare_digest(x_signature_256.strip(), expected):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Signature-256 HMAC signature")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

    alert_type = str(payload.get("alert_type", "external_alert"))
    severity = str(payload.get("severity", "info"))
    req_id = payload.get("request_id")
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO alert_sink_events (alert_type, severity, request_id, signature_valid, signature_header, payload)
                VALUES (%s, %s, %s, TRUE, %s, %s::jsonb)
                RETURNING id
                """,
                (alert_type, severity, req_id, x_signature_256.strip(), json.dumps(payload)),
            )
            aid = cur.fetchone()[0]
            conn.commit()
    return {"accepted": True, "alert_id": aid, "signature_valid": True}


@app.get("/api/metrics")
def api_metrics(x_access_token: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_token(x_access_token)
    return _collect_overview()


@app.get("/ui/overview")
def ui_overview() -> dict[str, Any]:
    return _collect_overview()


def _collect_overview() -> dict[str, Any]:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*),
                    COUNT(*) FILTER (WHERE status = 'active_grant'),
                    COUNT(*) FILTER (WHERE status IN ('pending_manager', 'pending_security')),
                    COUNT(*) FILTER (WHERE status = 'revoked_expired'),
                    COUNT(*) FILTER (WHERE status = 'denied'),
                    COUNT(*) FILTER (WHERE sla_escalated = TRUE)
                FROM access_requests
                """
            )
            totals = cur.fetchone()
            cur.execute("SELECT COUNT(*) FROM alert_sink_events WHERE signature_valid = TRUE")
            alerts_ok = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM audit_events")
            audit_cnt = cur.fetchone()[0]

            cur.execute(
                """
                SELECT r.request_id, r.requester_email, r.requester_name, r.resource_id, r.risk_tier,
                       r.ttl_label, r.status, r.current_stage, r.stages_required, r.sla_escalated,
                       t.token_nonce, t.signature_hex, t.expected_approver, t.stage_role, r.created_at
                FROM access_requests r
                LEFT JOIN LATERAL (
                    SELECT token_nonce, signature_hex, expected_approver, stage_role
                    FROM approval_tokens
                    WHERE request_id = r.request_id AND used = FALSE
                    ORDER BY stage DESC, id DESC
                    LIMIT 1
                ) t ON TRUE
                ORDER BY r.created_at DESC
                LIMIT 25
                """
            )
            reqs = [
                {
                    "request_id": r[0],
                    "requester_email": r[1],
                    "requester_name": r[2],
                    "resource_id": r[3],
                    "risk_tier": r[4],
                    "ttl_label": r[5],
                    "status": r[6],
                    "current_stage": r[7],
                    "stages_required": r[8],
                    "sla_escalated": r[9],
                    "pending_token": f"{r[10]}.{r[11]}" if r[10] and r[11] else None,
                    "expected_approver": r[12],
                    "stage_role": r[13],
                    "created_at": r[14].isoformat(),
                }
                for r in cur.fetchall()
            ]

            cur.execute(
                """
                SELECT grant_id, request_id, requester_email, resource_id, adapter, entitlement, status, granted_at, expires_at, revoked_at
                FROM active_grants
                ORDER BY granted_at DESC
                LIMIT 20
                """
            )
            grants = [
                {
                    "grant_id": g[0],
                    "request_id": g[1],
                    "requester_email": g[2],
                    "resource_id": g[3],
                    "adapter": g[4],
                    "entitlement": g[5],
                    "status": g[6],
                    "granted_at": g[7].isoformat(),
                    "expires_at": g[8].isoformat(),
                    "revoked_at": g[9].isoformat() if g[9] else None,
                }
                for g in cur.fetchall()
            ]

            cur.execute(
                """
                SELECT event_id, request_id, actor_email, event_type, risk_tier, resource_id, http_status, created_at
                FROM audit_events
                ORDER BY id DESC
                LIMIT 20
                """
            )
            audits = [
                {
                    "event_id": a[0],
                    "request_id": a[1],
                    "actor_email": a[2],
                    "event_type": a[3],
                    "risk_tier": a[4],
                    "resource_id": a[5],
                    "http_status": a[6],
                    "created_at": a[7].isoformat(),
                }
                for a in cur.fetchall()
            ]

            cur.execute(
                """
                SELECT id, alert_type, severity, request_id, signature_valid, received_at
                FROM alert_sink_events
                ORDER BY id DESC
                LIMIT 15
                """
            )
            alerts = [
                {
                    "id": a[0],
                    "alert_type": a[1],
                    "severity": a[2],
                    "request_id": a[3],
                    "signature_valid": a[4],
                    "received_at": a[5].isoformat(),
                }
                for a in cur.fetchall()
            ]

    return {
        "kpis": {
            "total_requests": totals[0],
            "active_grants": totals[1],
            "pending_approvals": totals[2],
            "revoked_expired": totals[3],
            "denied": totals[4],
            "sla_escalated": totals[5],
            "verified_hmac_alerts": alerts_ok,
            "audit_events": audit_cnt,
        },
        "requests": reqs,
        "grants": grants,
        "audit_events": audits,
        "alerts": alerts,
    }


CONTROL_UI_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>n8n Access Request Approval Hub — Control UI</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; background: #f7f7f7; color: #111; }
  header { background: #111; color: #fff; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }
  header h1 { margin: 0; font-size: 16px; letter-spacing: 0.3px; }
  header .meta { font-size: 12px; color: #ccc; }
  main { max-width: 1240px; margin: 18px auto; padding: 0 18px 28px; }
  .kpis { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 16px; }
  .kpi { background: #fff; border: 1px solid #d4d4d4; padding: 12px; border-radius: 4px; }
  .kpi .lbl { font-size: 11px; color: #555; text-transform: uppercase; letter-spacing: 0.4px; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; color: #111; }
  .grid { display: grid; grid-template-columns: 1.35fr 1fr; gap: 14px; margin-bottom: 14px; }
  .card { background: #fff; border: 1px solid #d4d4d4; border-radius: 4px; padding: 14px; }
  .card h2 { margin: 0 0 10px; font-size: 14px; border-bottom: 1px solid #e5e5e5; padding-bottom: 6px; display: flex; justify-content: space-between; }
  table { width: 100%; border-collapse: collapse; font-size: 11.5px; }
  th, td { text-align: left; padding: 5px 6px; border-bottom: 1px solid #ececec; }
  th { font-size: 10.5px; text-transform: uppercase; color: #444; background: #fafafa; }
  .badge { display: inline-block; padding: 2px 5px; font-size: 9.5px; font-weight: 700; border-radius: 3px; border: 1px solid #222; text-transform: uppercase; }
  .badge-dark { background: #111; color: #fff; }
  .badge-mid { background: #e5e5e5; color: #111; }
  .badge-light { background: #fff; color: #333; border-color: #999; }
  button { cursor: pointer; font-size: 10.5px; padding: 3px 7px; border-radius: 3px; border: 1px solid #111; background: #111; color: #fff; }
  button.secondary { background: #fff; color: #111; }
  button:hover { opacity: 0.85; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10.5px; }
  #toast { position: fixed; bottom: 16px; right: 16px; background: #111; color: #fff; padding: 10px 14px; border-radius: 4px; font-size: 12px; display: none; }
</style>
</head>
<body>
<header>
  <h1>Project 18 &mdash; n8n Access Request Approval &amp; JIT Provisioning Control UI</h1>
  <div class="meta">v1.0.0 &middot; 127.0.0.1:8108 &middot; HMAC-SHA256 Single-Use Tokens &middot; <button class="secondary" onclick="refreshAll()">Refresh</button></div>
</header>
<main>
  <section class="kpis">
    <div class="kpi"><div class="lbl">Total Requests</div><div class="val" id="kTotal">0</div></div>
    <div class="kpi"><div class="lbl">Active JIT Grants</div><div class="val" id="kActive">0</div></div>
    <div class="kpi"><div class="lbl">Pending Approvals</div><div class="val" id="kPending">0</div></div>
    <div class="kpi"><div class="lbl">Auto-Revoked</div><div class="val" id="kRevoked">0</div></div>
    <div class="kpi"><div class="lbl">Denied</div><div class="val" id="kDenied">0</div></div>
    <div class="kpi"><div class="lbl">Verified HMAC Alerts</div><div class="val" id="kAlerts">0</div></div>
  </section>
  <div class="grid">
    <div class="card">
      <h2>Access Requests &amp; One-Click Signed Decisions</h2>
      <table>
        <thead><tr><th>Request ID</th><th>Requester</th><th>Resource</th><th>Risk</th><th>TTL</th><th>Status</th><th>Action</th></tr></thead>
        <tbody id="reqsBody"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>JIT Grants &amp; TTL Countdown</h2>
      <table>
        <thead><tr><th>Grant ID</th><th>Resource</th><th>Adapter</th><th>Status</th><th>TTL Left</th></tr></thead>
        <tbody id="grantsBody"></tbody>
      </table>
    </div>
  </div>
  <div class="grid">
    <div class="card">
      <h2>Immutable Audit Trail (PostgreSQL 16)</h2>
      <table>
        <thead><tr><th>Event</th><th>Request</th><th>Actor</th><th>HTTP</th><th>Time (UTC)</th></tr></thead>
        <tbody id="auditBody"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>Verified HMAC-SHA256 Alert Sink</h2>
      <table>
        <thead><tr><th>ID</th><th>Alert Type</th><th>Severity</th><th>Request</th><th>HMAC</th></tr></thead>
        <tbody id="alertsBody"></tbody>
      </table>
    </div>
  </div>
</main>
<div id="toast"></div>
<script>
function showToast(msg) {
  var t = document.getElementById('toast');
  t.textContent = msg;
  t.style.display = 'block';
  setTimeout(function() { t.style.display = 'none'; }, 3500);
}
function fmtLeft(iso, status) {
  if (status !== 'active') return status;
  var diff = Math.floor((new Date(iso).getTime() - Date.now()) / 1000);
  if (diff <= 0) return 'expiring...';
  var h = Math.floor(diff / 3600);
  var m = Math.floor((diff % 3600) / 60);
  var s = diff % 60;
  return h > 0 ? (h + 'h ' + m + 'm') : (m + 'm ' + s + 's');
}
async function decideBtn(btn) {
  var reqId = btn.getAttribute('data-req');
  var token = btn.getAttribute('data-tok');
  var approver = btn.getAttribute('data-app');
  var decision = btn.getAttribute('data-dec');
  var res = await fetch('/ui/decision', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ request_id: reqId, token: token, decision: decision, approver_email: approver, comment: 'Decided via Control UI' })
  });
  var data = await res.json();
  if (!res.ok) { showToast('Error ' + res.status + ': ' + data.detail); return; }
  showToast(reqId + ' -> ' + data.status);
  await refreshAll();
}
async function refreshAll() {
  var res = await fetch('/ui/overview');
  var d = await res.json();
  document.getElementById('kTotal').textContent = d.kpis.total_requests;
  document.getElementById('kActive').textContent = d.kpis.active_grants;
  document.getElementById('kPending').textContent = d.kpis.pending_approvals;
  document.getElementById('kRevoked').textContent = d.kpis.revoked_expired;
  document.getElementById('kDenied').textContent = d.kpis.denied;
  document.getElementById('kAlerts').textContent = d.kpis.verified_hmac_alerts;
  document.getElementById('reqsBody').innerHTML = d.requests.slice(0, 10).map(function(r) {
    var riskCls = r.risk_tier === 'high' ? 'badge-dark' : (r.risk_tier === 'medium' ? 'badge-mid' : 'badge-light');
    var action = '<span class="mono">-</span>';
    if (r.pending_token && (r.status === 'pending_manager' || r.status === 'pending_security')) {
      action = '<button data-req="' + r.request_id + '" data-tok="' + r.pending_token + '" data-app="' + r.expected_approver + '" data-dec="approve" onclick="decideBtn(this)">Approve</button> ' +
               '<button class="secondary" data-req="' + r.request_id + '" data-tok="' + r.pending_token + '" data-app="' + r.expected_approver + '" data-dec="deny" onclick="decideBtn(this)">Deny</button>';
    }
    return '<tr>' +
      '<td class="mono">' + r.request_id + '</td>' +
      '<td>' + r.requester_email + '</td>' +
      '<td class="mono">' + r.resource_id + '</td>' +
      '<td><span class="badge ' + riskCls + '">' + r.risk_tier + '</span></td>' +
      '<td>' + r.ttl_label + '</td>' +
      '<td><span class="badge badge-light">' + r.status + '</span></td>' +
      '<td>' + action + '</td></tr>';
  }).join('');
  document.getElementById('grantsBody').innerHTML = d.grants.slice(0, 10).map(function(g) {
    return '<tr>' +
      '<td class="mono">' + g.grant_id + '</td>' +
      '<td class="mono">' + g.resource_id + '</td>' +
      '<td>' + g.adapter + '</td>' +
      '<td><span class="badge ' + (g.status === 'active' ? 'badge-dark' : 'badge-light') + '">' + g.status + '</span></td>' +
      '<td class="mono">' + fmtLeft(g.expires_at, g.status) + '</td></tr>';
  }).join('');
  document.getElementById('auditBody').innerHTML = d.audit_events.slice(0, 8).map(function(a) {
    return '<tr>' +
      '<td class="mono">' + a.event_type + '</td>' +
      '<td class="mono">' + (a.request_id || '-') + '</td>' +
      '<td>' + a.actor_email + '</td>' +
      '<td class="mono">' + a.http_status + '</td>' +
      '<td class="mono">' + a.created_at.slice(11, 19) + '</td></tr>';
  }).join('');
  document.getElementById('alertsBody').innerHTML = d.alerts.slice(0, 8).map(function(a) {
    return '<tr>' +
      '<td class="mono">#' + a.id + '</td>' +
      '<td class="mono">' + a.alert_type + '</td>' +
      '<td>' + a.severity + '</td>' +
      '<td class="mono">' + (a.request_id || '-') + '</td>' +
      '<td><span class="badge badge-dark">' + (a.signature_valid ? 'VERIFIED' : 'INVALID') + '</span></td></tr>';
  }).join('');
}
refreshAll();
setInterval(refreshAll, 5000);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def control_ui() -> HTMLResponse:
    return HTMLResponse(content=CONTROL_UI_HTML)
