-- Project 18: n8n Access Request Approval Flow (v1.0.0)
-- Internal-only PostgreSQL 16 schema

CREATE TABLE IF NOT EXISTS access_requests (
    id BIGSERIAL PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    idempotency_key TEXT NOT NULL UNIQUE,
    requester_email TEXT NOT NULL,
    requester_name TEXT NOT NULL,
    department TEXT NOT NULL DEFAULT 'Engineering',
    resource_id TEXT NOT NULL,
    resource_name TEXT NOT NULL,
    adapter TEXT NOT NULL,
    risk_tier TEXT NOT NULL CHECK (risk_tier IN ('low', 'medium', 'high')),
    ttl_label TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL CHECK (ttl_seconds >= 1),
    justification TEXT NOT NULL,
    ticket_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN (
        'pending_manager',
        'pending_security',
        'approved',
        'active_grant',
        'denied',
        'revoked_expired',
        'revoked_manual'
    )),
    stages_required INTEGER NOT NULL DEFAULT 0,
    current_stage INTEGER NOT NULL DEFAULT 0,
    stage1_approver TEXT,
    stage1_decided_by TEXT,
    stage1_decided_at TIMESTAMPTZ,
    stage2_approver TEXT,
    stage2_decided_by TEXT,
    stage2_decided_at TIMESTAMPTZ,
    backup_approver TEXT,
    sla_due_at TIMESTAMPTZ,
    sla_escalated BOOLEAN NOT NULL DEFAULT FALSE,
    sla_escalated_at TIMESTAMPTZ,
    denial_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS approval_tokens (
    id BIGSERIAL PRIMARY KEY,
    token_nonce TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES access_requests(request_id) ON DELETE CASCADE,
    stage INTEGER NOT NULL CHECK (stage IN (1, 2)),
    stage_role TEXT NOT NULL CHECK (stage_role IN ('manager', 'security')),
    expected_approver TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE,
    used_at TIMESTAMPTZ,
    used_by TEXT,
    used_decision TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS active_grants (
    id BIGSERIAL PRIMARY KEY,
    grant_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES access_requests(request_id) ON DELETE CASCADE,
    requester_email TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    adapter TEXT NOT NULL,
    entitlement TEXT NOT NULL,
    provider_ref TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked_expired', 'revoked_manual')),
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    request_id TEXT,
    actor_email TEXT NOT NULL,
    event_type TEXT NOT NULL,
    risk_tier TEXT,
    resource_id TEXT,
    http_status INTEGER NOT NULL DEFAULT 200,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alert_sink_events (
    id BIGSERIAL PRIMARY KEY,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    request_id TEXT,
    signature_valid BOOLEAN NOT NULL,
    signature_header TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests(status);
CREATE INDEX IF NOT EXISTS idx_access_requests_risk_tier ON access_requests(risk_tier);
CREATE INDEX IF NOT EXISTS idx_access_requests_sla ON access_requests(sla_due_at) WHERE sla_escalated = FALSE;
CREATE INDEX IF NOT EXISTS idx_approval_tokens_req ON approval_tokens(request_id, stage);
CREATE INDEX IF NOT EXISTS idx_active_grants_status_exp ON active_grants(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_events_req ON audit_events(request_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alert_sink_type ON alert_sink_events(alert_type, received_at DESC);
