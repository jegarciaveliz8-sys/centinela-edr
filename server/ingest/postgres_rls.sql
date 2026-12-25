-- PostgreSQL: aislamiento obligatorio por tenant_id
CREATE TABLE IF NOT EXISTS tenant_alerts (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    technique TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    verdict TEXT DEFAULT 'open',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE tenant_alerts ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON tenant_alerts
    USING (tenant_id = current_setting('app.current_tenant', true));
