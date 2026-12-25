import os
import sqlite3
import time
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/exclusions", tags=["exclusions"])

def init_exclusions() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS tenant_exclusions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                tenant_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                reason TEXT NOT NULL
            )
        """)

init_exclusions()

class ExclusionReq(BaseModel):
    kind: str  # "sha256" | "path_prefix" | "rule"
    value: str
    reason: str

@router.post("")
def add_exclusion(
    req: ExclusionReq,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    with sqlite3.connect(DB) as c:
        cur = c.execute(
            "INSERT INTO tenant_exclusions (ts, tenant_id, kind, value, reason) VALUES (?,?,?,?,?)",
            (time.time(), tenant_id, req.kind, req.value.strip(), req.reason[:300]),
        )
    return {"ok": True, "id": cur.lastrowid, "tenant_id": tenant_id}

def is_excluded(tenant_id: str, rule: str, path: str = "", sha256: str = "") -> bool:
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT kind, value FROM tenant_exclusions WHERE tenant_id=?",
            (tenant_id,),
        ).fetchall()
    for kind, val in rows:
        if kind == "rule" and val == rule:
            return True
        if kind == "sha256" and sha256 and val.lower() == sha256.lower():
            return True
        if kind == "path_prefix" and path and path.startswith(val):
            return True
    return False
