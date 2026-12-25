import os
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/hunts", tags=["scheduled-hunts"])

def init_hunts() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS scheduled_hunts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                comm_filter TEXT DEFAULT '',
                dst_port_filter INTEGER,
                lookback_sec INTEGER NOT NULL DEFAULT 3600,
                created_at REAL NOT NULL
            )
        """)

init_hunts()

class HuntReq(BaseModel):
    name: str
    comm_filter: str = ""
    dst_port_filter: int | None = None
    lookback_sec: int = 3600

@router.post("")
def create_hunt(
    req: HuntReq,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    with sqlite3.connect(DB) as c:
        cur = c.execute(
            """
            INSERT INTO scheduled_hunts
            (tenant_id, name, comm_filter, dst_port_filter, lookback_sec, created_at)
            VALUES (?,?,?,?,?,?)
            """,
            (
                tenant_id,
                req.name.strip(),
                req.comm_filter.strip(),
                req.dst_port_filter,
                max(60, req.lookback_sec),
                time.time(),
            ),
        )
    return {"ok": True, "hunt_id": cur.lastrowid, "tenant_id": tenant_id}

@router.post("/{hunt_id}/run")
def run_hunt(
    hunt_id: int,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    with sqlite3.connect(DB) as c:
        hunt = c.execute(
            """
            SELECT name, comm_filter, dst_port_filter, lookback_sec
            FROM scheduled_hunts WHERE id=? AND tenant_id=?
            """,
            (hunt_id, tenant_id),
        ).fetchone()
        if not hunt:
            raise HTTPException(status_code=404, detail="Hunt no encontrado")
        name, comm_f, port_f, lookback = hunt
        clauses = ["ts >= ?"]
        params: list[object] = [time.time() - lookback]
        if comm_f:
            clauses.append("comm = ?")
            params.append(comm_f)
        if port_f is not None:
            clauses.append("dst_port = ?")
            params.append(port_f)
        rows = c.execute(
            f"SELECT ts, host_id, pid, comm, path, dst_ip, dst_port FROM telemetry_graph WHERE {' AND '.join(clauses)} ORDER BY ts DESC LIMIT 100",
            params,
        ).fetchall()
    return {"hunt_id": hunt_id, "name": name, "matches": len(rows), "rows": rows}
