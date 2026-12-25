import os
import shlex
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from server.auth import require_admin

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
                status TEXT NOT NULL,
                output TEXT DEFAULT ''
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS sensor_health (
                host_id TEXT PRIMARY KEY,
                ts REAL NOT NULL,
                kernel TEXT NOT NULL,
                spool_files INTEGER NOT NULL,
                ringbuf_drops INTEGER NOT NULL
            )
        """)

init_rtr_audit()

class RTRCommand(BaseModel):
    operator: str
    host_id: str
    command: str

class RTRResult(BaseModel):
    audit_id: int
    status: str
    output: str

class HealthBeat(BaseModel):
    kernel: str
    spool_files: int
    ringbuf_drops: int = 0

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
        cur = c.execute(
            "INSERT INTO rtr_audit (ts, operator, host_id, command, status) VALUES (?,?,?,?,?)",
            (time.time(), admin, req.host_id, req.command, "QUEUED"),
        )
        audit_id = cur.lastrowid
    return {"ok": True, "audit_id": audit_id, "host_id": req.host_id, "bin": parts[0], "args": parts[1:]}

@router.get("/poll/{host_id}")
def poll_host_commands(host_id: str) -> dict:
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT id, command FROM rtr_audit WHERE host_id=? AND status='QUEUED' ORDER BY id ASC LIMIT 10",
            (host_id,),
        ).fetchall()
        for row_id, _ in rows:
            c.execute("UPDATE rtr_audit SET status='DISPATCHED' WHERE id=?", (row_id,))
    return {"host_id": host_id, "commands": [{"id": r[0], "command": r[1]} for r in rows]}

@router.post("/result")
def submit_result(res: RTRResult) -> dict:
    with sqlite3.connect(DB) as c:
        c.execute(
            "UPDATE rtr_audit SET status=?, output=? WHERE id=?",
            (res.status, res.output[:8000], res.audit_id),
        )
    return {"ok": True}

@router.post("/health/{host_id}")
def record_health(host_id: str, beat: HealthBeat) -> dict:
    with sqlite3.connect(DB) as c:
        c.execute(
            "INSERT OR REPLACE INTO sensor_health (host_id, ts, kernel, spool_files, ringbuf_drops) VALUES (?,?,?,?,?)",
            (host_id, time.time(), beat.kernel, beat.spool_files, beat.ringbuf_drops),
        )
    return {"ok": True}

@router.get("/audit")
def list_audit(limit: int = 100, _admin: str = Depends(require_admin)) -> dict:
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT id, ts, operator, host_id, command, status, output FROM rtr_audit ORDER BY id DESC LIMIT ?",
            (min(limit, 500),),
        ).fetchall()
    return {"count": len(rows), "audit": rows}
