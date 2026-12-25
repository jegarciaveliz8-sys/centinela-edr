import os
import shlex
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from server.auth import require_admin
from pydantic import BaseModel

DB = os.getenv("CENTINELA_DB", "centinela.db")
ALLOWED_CMDS = {"ps", "ss", "ls", "cat", "sha256sum", "uname", "id", "kill", "quarantine"}

router = APIRouter(prefix="/api/rtr", tags=["rtr"])

def init_rtr_audit() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS rtr_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                operator TEXT NOT NULL,
                host_id TEXT NOT NULL,
                command TEXT NOT NULL,
                status TEXT NOT NULL
            )
        """)

init_rtr_audit()

class RTRCommand(BaseModel):
    operator: str
    host_id: str
    command: str

@router.post("/dispatch")
def dispatch_rtr(req: RTRCommand, admin: str = Depends(require_admin)) -> dict:
    parts = shlex.split(req.command.strip())
    if not parts or parts[0] not in ALLOWED_CMDS:
        with sqlite3.connect(DB) as c:
            c.execute(
                "INSERT INTO rtr_audit (ts, operator, host_id, command, status) VALUES (?,?,?,?,?)",
                (time.time(), admin, req.host_id, req.command, "BLOCKED"),
            )
        raise HTTPException(status_code=403, detail=f"Comando no permitido en RTR: {parts[0] if parts else ''}")

    with sqlite3.connect(DB) as c:
        c.execute(
            "INSERT INTO rtr_audit (ts, operator, host_id, command, status) VALUES (?,?,?,?,?)",
            (time.time(), admin, req.host_id, req.command, "QUEUED"),
        )
    return {"ok": True, "host_id": req.host_id, "bin": parts[0], "args": parts[1:]}

@router.get("/audit")
def list_audit(limit: int = 100, _admin: str = Depends(require_admin)) -> dict:
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT ts, operator, host_id, command, status FROM rtr_audit ORDER BY id DESC LIMIT ?",
            (min(limit, 500),),
        ).fetchall()
    return {"count": len(rows), "audit": rows}
