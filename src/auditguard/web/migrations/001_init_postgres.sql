-- AuditGuard PR #16 Wave A: PostgreSQL SSOT + Transactional Outbox 初始化迁移
-- 全线幂等（IF NOT EXISTS），严禁浮点金额（全部金额列为 TEXT）

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    employee_id TEXT,
    approver_id TEXT,
    logged_at TEXT NOT NULL,
    entry_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS claims_projection (
    claim_id TEXT PRIMARY KEY,
    employee_id TEXT,
    effective_status TEXT NOT NULL,
    has_system_fallback INTEGER NOT NULL,
    has_infra_llm_error INTEGER NOT NULL,
    rule_mask INTEGER NOT NULL,
    rule_ids_json TEXT NOT NULL,
    policy_refs_json TEXT NOT NULL,
    max_amount_diff TEXT,
    event_count INTEGER NOT NULL,
    first_event_at TEXT,
    last_event_at TEXT,
    etag TEXT NOT NULL,
    raw_claim_json TEXT,
    amount TEXT,
    merchant TEXT,
    reason TEXT,
    category TEXT,
    city TEXT,
    claim_date TEXT,
    nights INTEGER,
    employee_level TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS claim_snapshots (
    claim_id TEXT PRIMARY KEY,
    raw_claim_json TEXT NOT NULL,
    amount TEXT,
    merchant TEXT,
    reason TEXT,
    category TEXT,
    city TEXT,
    claim_date TEXT,
    nights INTEGER,
    employee_level TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    status_code INTEGER,
    response_json TEXT,
    created_at_utc TEXT NOT NULL,
    PRIMARY KEY (idempotency_key, endpoint)
);

CREATE TABLE IF NOT EXISTS batch_jobs (
    job_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    fault_injection TEXT NOT NULL,
    dataset_sha256 TEXT NOT NULL,
    checkpoint_schema_version INTEGER NOT NULL,
    planned_count INTEGER NOT NULL,
    completed_count INTEGER NOT NULL,
    consecutive_llm_errors INTEGER NOT NULL,
    aborted_at_case_id TEXT,
    abort_reason TEXT,
    resume_count INTEGER NOT NULL DEFAULT 0,
    checkpoint_json TEXT NOT NULL,
    latest_metrics_json TEXT,
    report_id TEXT,
    error_message TEXT,
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL,
    finished_at_utc TEXT
);

CREATE TABLE IF NOT EXISTS audit_event_policy_refs (
    event_id TEXT NOT NULL,
    policy_ref TEXT NOT NULL,
    PRIMARY KEY (event_id, policy_ref)
);

CREATE TABLE IF NOT EXISTS audit_outbox (
    outbox_id BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'DELIVERED', 'DEAD_LETTER')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_retry_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ
);

-- 业务检索与导出索引
CREATE INDEX IF NOT EXISTS idx_claims_status
    ON claims_projection (effective_status);
CREATE INDEX IF NOT EXISTS idx_claims_employee
    ON claims_projection (employee_id);
CREATE INDEX IF NOT EXISTS idx_claims_emp_date
    ON claims_projection (employee_id, claim_date);
CREATE INDEX IF NOT EXISTS idx_claims_last_event
    ON claims_projection (last_event_at);

CREATE INDEX IF NOT EXISTS idx_events_claim
    ON audit_events (claim_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_type
    ON audit_events (event_type);
CREATE INDEX IF NOT EXISTS idx_events_logged
    ON audit_events (logged_at);
CREATE INDEX IF NOT EXISTS idx_audit_events_employee_id
    ON audit_events (employee_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_approver_id
    ON audit_events (approver_id);

CREATE INDEX IF NOT EXISTS idx_audit_event_policy_refs_ref
    ON audit_event_policy_refs (policy_ref);

CREATE INDEX IF NOT EXISTS idx_batch_jobs_status_created
    ON batch_jobs (status, created_at_utc DESC);

CREATE INDEX IF NOT EXISTS idx_audit_outbox_pending
    ON audit_outbox (next_retry_at, outbox_id)
    WHERE status = 'PENDING';
