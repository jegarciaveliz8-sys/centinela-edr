import os
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
VALID_TYPES = {"sha256", "ipv4", "domain"}
VALID_ACTIONS = {"detect", "prevent"}

router = APIRouter(prefix="/api/iocs", tags=["custom-iocs"])

def init_custom_iocs() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS custom_iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                value TEXT NOT NULL,
                action TEXT NOT NULL,
                severity TEXT NOT NULL,
                expires_at REAL NOT NULL,
                UNIQUE(tenant_id, ioc_type, value)
            )
        """)

init_custom_iocs()

class CustomIOCReq(BaseModel):
    ioc_type: str
    value: str
    action: str = "detect"
    severity: str = "HIGH"
    ttl_hours: int = 168

@router.post("")
def upsert_ioc(
    req: CustomIOCReq,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    if req.ioc_type not in VALID_TYPES:
        raise HTTPException(status_code=400, detail="ioc_type invalido: usa sha256, ipv4 o domain")
    if req.action not in VALID_ACTIONS:
        raise HTTPException(status_code=400, detail="action invalida: usa detect o prevent")
    exp = time.time() + (max(1, req.ttl_hours) * 3600)
    norm_val = req.value.strip().lower()
    with sqlite3.connect(DB) as c:
        c.execute(
            """
            INSERT INTO custom_iocs (tenant_id, ioc_type, value, action, severity, expires_at)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(tenant_id, ioc_type, value) DO UPDATE SET
                action=excluded.action,
                severity=excluded.severity,
                expires_at=excluded.expires_at
            """,
            (tenant_id, req.ioc_type, norm_val, req.action, req.severity.upper(), exp),
        )
    return {"ok": True, "tenant_id": tenant_id, "ioc_type": req.ioc_type, "value": norm_val, "expires_at": exp}

def match_custom_ioc(tenant_id: str, ioc_type: str, value: str) -> dict | None:
    if not value:
        return None
    now = time.time()
    with sqlite3.connect(DB) as c:
        row = c.execute(
            """
            SELECT action, severity FROM custom_iocs
            WHERE tenant_id=? AND ioc_type=? AND value=? AND expires_at > ?
            """,
            (tenant_id, ioc_type, value.strip().lower(), now),
        ).fetchone()
    if not row:
        return None
    return {"ioc_type": ioc_type, "value": value.strip().lower(), "action": row[0], "severity": row[1]}
