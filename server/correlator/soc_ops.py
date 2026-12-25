import os
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/soc/ops", tags=["soc-ops"])

def init_soc_ops() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS tenant_roe (
                tenant_id TEXT PRIMARY KEY,
                auto_isolate_allowed INTEGER NOT NULL DEFAULT 0,
                protected_hosts TEXT DEFAULT '',
                mtta_target_sec INTEGER NOT NULL DEFAULT 900,
                mttc_target_sec INTEGER NOT NULL DEFAULT 1800
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS incident_sla (
                alert_id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                created_ts REAL NOT NULL,
                ack_ts REAL,
                contained_ts REAL
            )
        """)

init_soc_ops()

class RoEPolicy(BaseModel):
    auto_isolate_allowed: bool = False
    protected_hosts: str = ""
    mtta_target_sec: int = 900
    mttc_target_sec: int = 1800

@router.post("/roe")
def set_roe(
    policy: RoEPolicy,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    with sqlite3.connect(DB) as c:
        c.execute(
            """
            INSERT OR REPLACE INTO tenant_roe
            (tenant_id, auto_isolate_allowed, protected_hosts, mtta_target_sec, mttc_target_sec)
            VALUES (?,?,?,?,?)
            """,
            (
                tenant_id,
                int(policy.auto_isolate_allowed),
                policy.protected_hosts,
                policy.mtta_target_sec,
                policy.mttc_target_sec,
            ),
        )
    return {"ok": True, "tenant_id": tenant_id}

@router.post("/sla/{alert_id}/{stage}")
def mark_sla(
    alert_id: int,
    stage: str,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    if stage not in {"open", "ack", "contained"}:
        raise HTTPException(status_code=400, detail="Etapa invalida: usa open, ack o contained")
    now = time.time()
    with sqlite3.connect(DB) as c:
        if stage == "open":
            c.execute(
                "INSERT OR IGNORE INTO incident_sla (alert_id, tenant_id, created_ts) VALUES (?,?,?)",
                (alert_id, tenant_id, now),
            )
        elif stage == "ack":
            c.execute("UPDATE incident_sla SET ack_ts=? WHERE alert_id=?", (now, alert_id))
        elif stage == "contained":
            c.execute("UPDATE incident_sla SET contained_ts=? WHERE alert_id=?", (now, alert_id))
        row = c.execute(
            "SELECT created_ts, ack_ts, contained_ts FROM incident_sla WHERE alert_id=?",
            (alert_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Incidente no registrado")
    created_ts, ack_ts, contained_ts = row
    return {
        "alert_id": alert_id,
        "tenant_id": tenant_id,
        "mtta_sec": round(ack_ts - created_ts, 3) if ack_ts else None,
        "mttc_sec": round(contained_ts - created_ts, 3) if contained_ts else None,
    }
