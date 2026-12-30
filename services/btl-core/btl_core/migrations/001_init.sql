-- Bharat Trust Log (BTL) — TB-2 Core Service Initial Schema (001_init.sql)
-- Trust Boundary: TB-2 (SQLite WAL, separate DB file per ADR-01 / ADR-16).
-- Triggers defend against accidental in-DB mutation; cryptographic tamper-evidence
-- depends on RFC 9162 Merkle roots and independent witness cosignatures.

-- DM-04: Organizations
CREATE TABLE IF NOT EXISTS organizations (
    org_id TEXT PRIMARY KEY,
    source_uri TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK(status IN ('Pending','Active','Suspended')),
    allowed_event_types_json TEXT NOT NULL,
    coverage_start_date TEXT NOT NULL,
    reinstatement_allowed INTEGER NOT NULL DEFAULT 0,
    created_at_utc TEXT NOT NULL
);

-- Hash-only service bearer token metadata (NF05: never store plaintext tokens)
CREATE TABLE IF NOT EXISTS service_tokens (
    token_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id),
    principal_role TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE,
    revoked_at_utc TEXT
);

-- DM-05: Issuer keys (log-position validity and compromise window per ADR-04)
CREATE TABLE IF NOT EXISTS issuer_keys (
    org_id TEXT NOT NULL REFERENCES organizations(org_id),
    key_id TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    role TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('Pending','Active','Retiring','Retired','Revoked')),
    reg_log_index INTEGER NOT NULL,
    retired_log_index INTEGER,
    revoked_log_index INTEGER,
    compromise_start_index INTEGER,
    PRIMARY KEY (org_id, key_id)
);

-- DM-06: Append-only Merkle leaves
CREATE TABLE IF NOT EXISTS merkle_leaves (
    leaf_index INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    canonical_hash TEXT NOT NULL,
    envelope_bytes BLOB NOT NULL,
    leaf_hash BLOB NOT NULL,
    submission_class TEXT NOT NULL,
    decision_time TEXT,
    submission_time TEXT,
    accepted_at TEXT NOT NULL,
    UNIQUE(source, event_id)
);

CREATE INDEX IF NOT EXISTS idx_merkle_leaves_event_id
ON merkle_leaves(event_id);

CREATE TRIGGER IF NOT EXISTS trg_merkle_leaves_no_update
BEFORE UPDATE ON merkle_leaves
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION');
END;

CREATE TRIGGER IF NOT EXISTS trg_merkle_leaves_no_delete
BEFORE DELETE ON merkle_leaves
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION');
END;

-- DM-07: Idempotency index
CREATE TABLE IF NOT EXISTS idempotency_index (
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    canonical_hash TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    leaf_index INTEGER,
    inclusion_status TEXT NOT NULL CHECK(inclusion_status IN ('pending','included')),
    PRIMARY KEY (source, event_id)
);

-- DM-08: Rebuildable lineage heads projection
CREATE TABLE IF NOT EXISTS lineage_heads (
    record_ref TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    latest_event_id TEXT NOT NULL,
    current_state TEXT NOT NULL,
    version INTEGER NOT NULL,
    active_uniqueness_tag TEXT,
    dispute_state TEXT NOT NULL DEFAULT 'No Dispute',
    open_dispute_id TEXT,
    objection_flag INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_active_uniqueness_tag
ON lineage_heads(active_uniqueness_tag)
WHERE active_uniqueness_tag IS NOT NULL;

-- DM-09: Append-only checkpoints (only cosignatures_json & is_witnessed updatable)
CREATE TABLE IF NOT EXISTS checkpoints (
    tree_size INTEGER PRIMARY KEY,
    log_id TEXT NOT NULL,
    root_hash_b64 TEXT NOT NULL,
    timestamp_unix INTEGER NOT NULL,
    checkpoint_text TEXT NOT NULL,
    operator_sig_line TEXT NOT NULL,
    cosignatures_json TEXT NOT NULL DEFAULT '[]',
    is_witnessed INTEGER NOT NULL DEFAULT 0
);

CREATE TRIGGER IF NOT EXISTS trg_checkpoints_no_delete
BEFORE DELETE ON checkpoints
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION');
END;

CREATE TRIGGER IF NOT EXISTS trg_checkpoints_immutable_fields
BEFORE UPDATE ON checkpoints
WHEN NEW.tree_size IS NOT OLD.tree_size
  OR NEW.log_id IS NOT OLD.log_id
  OR NEW.root_hash_b64 IS NOT OLD.root_hash_b64
  OR NEW.timestamp_unix IS NOT OLD.timestamp_unix
  OR NEW.checkpoint_text IS NOT OLD.checkpoint_text
  OR NEW.operator_sig_line IS NOT OLD.operator_sig_line
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION');
END;

-- NFR-OBS-02: Redacted security audit log (no tokens, nonces N, keys, or PII)
CREATE TABLE IF NOT EXISTS security_audit_logs (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    request_id TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    error_code TEXT NOT NULL,
    route TEXT NOT NULL,
    org_id TEXT,
    event_type TEXT,
    reason TEXT NOT NULL
);
