import os
import sqlite3
import time
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/fim", tags=["fim"])

def init_fim() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS fim_baselines (
                tenant_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY (tenant_id, host_id, path)
            )
        """)

init_fim()

class FIMSample(BaseModel):
    host_id: str
    path: str
    sha256: str

@router.post("/check")
def check_file_integrity(
    sample: FIMSample,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    now = time.time()
    digest = sample.sha256.strip().lower()
    with sqlite3.connect(DB) as c:
        row = c.execute(
            """
            SELECT sha256 FROM fim_baselines
            WHERE tenant_id=? AND host_id=? AND path=?
            """,
            (tenant_id, sample.host_id, sample.path),
        ).fetchone()
        if not row:
            c.execute(
                "INSERT INTO fim_baselines (tenant_id, host_id, path, sha256, updated_at) VALUES (?,?,?,?,?)",
                (tenant_id, sample.host_id, sample.path, digest, now),
            )
            return {"status": "BASELINE_CREATED", "drift": False, "path": sample.path}

        previous = row[0]
        if previous == digest:
            return {"status": "UNCHANGED", "drift": False, "path": sample.path}

        c.execute(
            "UPDATE fim_baselines SET sha256=?, updated_at=? WHERE tenant_id=? AND host_id=? AND path=?",
            (digest, now, tenant_id, sample.host_id, sample.path),
        )
    return {
        "status": "MODIFIED",
        "drift": True,
        "technique": "T1565.001",
        "path": sample.path,
        "previous_sha256": previous,
        "current_sha256": digest,
    }
