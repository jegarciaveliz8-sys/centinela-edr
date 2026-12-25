-- ClickHouse: telemetria particionada por dia con TTL de 30 dias
CREATE TABLE IF NOT EXISTS telemetry_events_mt (
    tenant_id LowCardinality(String),
    ts DateTime64(6),
    host_id LowCardinality(String),
    cgroup_id UInt64,
    process_guid FixedString(64),
    parent_guid FixedString(64),
    pid UInt32,
    ppid UInt32,
    uid UInt32,
    kind UInt8,
    comm LowCardinality(String),
    path String,
    dst_ip String,
    dst_port UInt16,
    sha256 String
) ENGINE = MergeTree()
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant_id, host_id, parent_guid, process_guid, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY;
