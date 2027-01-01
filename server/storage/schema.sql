PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS processed_batches (
    batch_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    received_at REAL NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    accepted INTEGER NOT NULL DEFAULT 0,
    alerts_triggered INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, host_id, batch_id)
);

CREATE INDEX IF NOT EXISTS idx_processed_batches_received_at
    ON processed_batches (received_at);

CREATE TABLE IF NOT EXISTS telemetry_graph (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    host_id TEXT NOT NULL,
    cgroup_id INTEGER,
    process_guid TEXT,
    parent_guid TEXT,
    pid INTEGER,
    ppid INTEGER,
    uid INTEGER,
    kind INTEGER NOT NULL,
    comm TEXT,
    path TEXT,
    dst_ip TEXT,
    dst_port INTEGER,
    sha256 TEXT,
    tenant_id TEXT NOT NULL DEFAULT 'default'
);

CREATE INDEX IF NOT EXISTS idx_telemetry_graph_ts
    ON telemetry_graph (ts);

CREATE INDEX IF NOT EXISTS idx_telemetry_graph_guid
    ON telemetry_graph (tenant_id, host_id, process_guid);

CREATE INDEX IF NOT EXISTS idx_telemetry_graph_parent_guid
    ON telemetry_graph (tenant_id, host_id, parent_guid);

CREATE TABLE IF NOT EXISTS ioa_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    host_id TEXT NOT NULL,
    technique TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail TEXT NOT NULL,
    process_guid TEXT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    rule_version TEXT NOT NULL DEFAULT '1.1.0',
    status TEXT NOT NULL DEFAULT 'OPEN'
);

CREATE INDEX IF NOT EXISTS idx_ioa_alerts_host_ts
    ON ioa_alerts (tenant_id, host_id, ts DESC);

CREATE TABLE IF NOT EXISTS alert_suppression (
    tenant_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    rule TEXT NOT NULL,
    process_guid TEXT NOT NULL DEFAULT '',
    last_alert_ts REAL NOT NULL,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, host_id, rule, process_guid)
);

CREATE INDEX IF NOT EXISTS idx_alert_suppression_ts
    ON alert_suppression (last_alert_ts);

CREATE TABLE IF NOT EXISTS soar_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    host_id TEXT NOT NULL,
    rule TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    tenant_id TEXT NOT NULL DEFAULT 'default',
    status TEXT NOT NULL DEFAULT 'RECORDED',
    reason TEXT,
    lease_expires_at REAL
);

CREATE INDEX IF NOT EXISTS idx_soar_actions_host_ts
    ON soar_actions (tenant_id, host_id, ts DESC);
