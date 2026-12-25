import os
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
SENSITIVE_ACTIONS = {"unisolate", "disable_tamper", "revoke_host", "kill"}

router = APIRouter(prefix="/api/approvals", tags=["dual-control"])

def init_approvals() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS dual_control_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                requested_by TEXT NOT NULL,
                approved_by TEXT,
                status TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
        """)

init_approvals()

class ApprovalReq(BaseModel):
    host_id: str
    action: str
    target: str = ""
    requester_id: str
    ttl_minutes: int = 30

class DecisionReq(BaseModel):
    approver_id: str
    approve: bool = True

@router.post("/request")
def request_sensitive_action(
    req: ApprovalReq,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    if req.action not in SENSITIVE_ACTIONS:
        raise HTTPException(status_code=400, detail="Accion no catalogada para dual-control")
    now = time.time()
    exp = now + (max(1, req.ttl_minutes) * 60)
    with sqlite3.connect(DB) as c:
        cur = c.execute(
            """
            INSERT INTO dual_control_requests
            (tenant_id, host_id, action, target, requested_by, status, created_at, expires_at)
            VALUES (?,?,?,?,?,'PENDING',?,?)
            """,
            (tenant_id, req.host_id, req.action, req.target, req.requester_id.strip(), now, exp),
        )
    return {"ok": True, "request_id": cur.lastrowid, "status": "PENDING", "expires_at": exp}

@router.post("/{request_id}/decide")
def decide_sensitive_action(
    request_id: int,
    decision: DecisionReq,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    now = time.time()
    approver = decision.approver_id.strip()
    with sqlite3.connect(DB) as c:
        row = c.execute(
            """
            SELECT requested_by, status, expires_at
            FROM dual_control_requests
            WHERE id=? AND tenant_id=?
            """,
            (request_id, tenant_id),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Solicitud no encontrada")
        requested_by, status, expires_at = row
        if status != "PENDING" or now > expires_at:
            raise HTTPException(status_code=409, detail="Solicitud ya resuelta o expirada")
        if approver == requested_by:
            raise HTTPException(status_code=403, detail="El aprobador debe ser distinto del solicitante")

        new_status = "APPROVED" if decision.approve else "REJECTED"
        c.execute(
            "UPDATE dual_control_requests SET approved_by=?, status=? WHERE id=?",
            (approver, new_status, request_id),
        )
    return {"ok": True, "request_id": request_id, "status": new_status, "approved_by": approver}
