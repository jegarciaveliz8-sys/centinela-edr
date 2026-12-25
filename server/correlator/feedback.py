import os
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
VALID_VERDICTS = {"true_positive", "false_positive", "benign_admin"}

router = APIRouter(prefix="/api/soc", tags=["soc-feedback"])

def init_feedback() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS alert_feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                tenant_id TEXT NOT NULL,
                alert_id INTEGER NOT NULL,
                analyst TEXT NOT NULL,
                verdict TEXT NOT NULL,
                notes TEXT DEFAULT ''
            )
        """)

init_feedback()

class VerdictReq(BaseModel):
    alert_id: int
    verdict: str
    notes: str = ""

@router.post("/verdict")
def record_verdict(
    req: VerdictReq,
    analyst: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    if req.verdict not in VALID_VERDICTS:
        raise HTTPException(status_code=400, detail=f"Veredicto invalido: {req.verdict}")
    with sqlite3.connect(DB) as c:
        c.execute(
            "INSERT INTO alert_feedback (ts, tenant_id, alert_id, analyst, verdict, notes) VALUES (?,?,?,?,?,?)",
            (time.time(), tenant_id, req.alert_id, analyst, req.verdict, req.notes[:500]),
        )
    return {"ok": True, "tenant_id": tenant_id, "alert_id": req.alert_id, "verdict": req.verdict}
