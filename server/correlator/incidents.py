import json
import os
import sqlite3
import time
from fastapi import APIRouter, Depends
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
INCIDENT_WINDOW_SEC = 1800.0
SEV_WEIGHTS = {"LOW": 15, "MEDIUM": 30, "HIGH": 55, "CRITICAL": 80}

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

def init_incidents() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                state TEXT NOT NULL,
                crowd_score INTEGER NOT NULL,
                techniques_json TEXT NOT NULL,
                alert_count INTEGER NOT NULL,
                opened_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
        """)

init_incidents()

def attach_alert_to_incident(tenant_id: str, host_id: str, technique: str, severity: str) -> int:
    now = time.time()
    weight = SEV_WEIGHTS.get(severity.upper(), 20)
    with sqlite3.connect(DB) as c:
        row = c.execute(
            """
            SELECT id, crowd_score, techniques_json, alert_count
            FROM incidents
            WHERE tenant_id=? AND host_id=? AND state='open' AND updated_at >= ?
            ORDER BY updated_at DESC LIMIT 1
            """,
            (tenant_id, host_id, now - INCIDENT_WINDOW_SEC),
        ).fetchone()
        if row:
            inc_id, score, techs_raw, count = row
            techs = sorted(set(json.loads(techs_raw)) | {technique})
            new_score = min(100, score + max(10, weight // 2))
            c.execute(
                """
                UPDATE incidents
                SET crowd_score=?, techniques_json=?, alert_count=?, updated_at=?
                WHERE id=?
                """,
                (new_score, json.dumps(techs), count + 1, now, inc_id),
            )
            return int(inc_id)
        cur = c.execute(
            """
            INSERT INTO incidents
            (tenant_id, host_id, state, crowd_score, techniques_json, alert_count, opened_at, updated_at)
            VALUES (?,?,'open',?,?,1,?,?)
            """,
            (tenant_id, host_id, min(100, weight), json.dumps([technique]), now, now),
        )
        return int(cur.lastrowid)

@router.get("")
def list_incidents(
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            """
            SELECT id, host_id, state, crowd_score, techniques_json, alert_count, opened_at, updated_at
            FROM incidents WHERE tenant_id=? ORDER BY updated_at DESC LIMIT 100
            """,
            (tenant_id,),
        ).fetchall()
    return {
        "tenant_id": tenant_id,
        "count": len(rows),
        "incidents": [
            {
                "id": r[0], "host_id": r[1], "state": r[2], "crowd_score": r[3],
                "techniques": json.loads(r[4]), "alert_count": r[5],
                "opened_at": r[6], "updated_at": r[7],
            }
            for r in rows
        ],
    }
