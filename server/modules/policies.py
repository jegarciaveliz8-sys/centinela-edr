import os
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
VALID_MODES = {"detect_only", "balanced", "aggressive"}

router = APIRouter(prefix="/api/policies", tags=["prevention-policies"])

def init_policies() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS prevention_policies (
                tenant_id TEXT NOT NULL,
                host_group TEXT NOT NULL,
                mode TEXT NOT NULL,
                block_mem_exec INTEGER NOT NULL,
                block_preload INTEGER NOT NULL,
                auto_quarantine INTEGER NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY (tenant_id, host_group)
            )
        """)

init_policies()

class PolicyReq(BaseModel):
    host_group: str
    mode: str = "balanced"
    block_mem_exec: bool = True
    block_preload: bool = True
    auto_quarantine: bool = False

@router.post("")
def upsert_policy(
    req: PolicyReq,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    if req.mode not in VALID_MODES:
        raise HTTPException(status_code=400, detail="mode invalido: usa detect_only, balanced o aggressive")
    now = time.time()
    group = req.host_group.strip().lower()
    with sqlite3.connect(DB) as c:
        c.execute(
            """
            INSERT INTO prevention_policies
            (tenant_id, host_group, mode, block_mem_exec, block_preload, auto_quarantine, updated_at)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(tenant_id, host_group) DO UPDATE SET
                mode=excluded.mode,
                block_mem_exec=excluded.block_mem_exec,
                block_preload=excluded.block_preload,
                auto_quarantine=excluded.auto_quarantine,
                updated_at=excluded.updated_at
            """,
            (
                tenant_id,
                group,
                req.mode,
                int(req.block_mem_exec),
                int(req.block_preload),
                int(req.auto_quarantine),
                now,
            ),
        )
    return {"ok": True, "tenant_id": tenant_id, "host_group": group, "mode": req.mode}

@router.get("/{host_group}")
def get_policy(
    host_group: str,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    group = host_group.strip().lower()
    with sqlite3.connect(DB) as c:
        row = c.execute(
            """
            SELECT mode, block_mem_exec, block_preload, auto_quarantine, updated_at
            FROM prevention_policies
            WHERE tenant_id=? AND host_group=?
            """,
            (tenant_id, group),
        ).fetchone()
    if not row:
        return {
            "tenant_id": tenant_id,
            "host_group": group,
            "mode": "balanced",
            "block_mem_exec": True,
            "block_preload": True,
            "auto_quarantine": False,
        }
    return {
        "tenant_id": tenant_id,
        "host_group": group,
        "mode": row[0],
        "block_mem_exec": bool(row[1]),
        "block_preload": bool(row[2]),
        "auto_quarantine": bool(row[3]),
        "updated_at": row[4],
    }

def init_folder_rules() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS blocked_folder_rules (
                tenant_id TEXT NOT NULL,
                host_group TEXT NOT NULL,
                folder TEXT NOT NULL,
                mode TEXT NOT NULL,
                PRIMARY KEY (tenant_id, host_group, folder)
            )
        """)

init_folder_rules()

class FolderRuleReq(BaseModel):
    host_group: str = "default"
    folder: str
    mode: str = "prevent"

@router.post("/folders")
def upsert_folder_rule(
    req: FolderRuleReq,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    folder = req.folder.strip()
    if not folder.startswith("/"):
        raise HTTPException(status_code=400, detail="La carpeta debe iniciar con /")
    if not folder.endswith("/"):
        folder += "/"
    if req.mode not in {"detect", "prevent"}:
        raise HTTPException(status_code=400, detail="mode invalido: usa detect o prevent")
    group = req.host_group.strip().lower()
    with sqlite3.connect(DB) as c:
        c.execute(
            """
            INSERT INTO blocked_folder_rules (tenant_id, host_group, folder, mode)
            VALUES (?,?,?,?)
            ON CONFLICT(tenant_id, host_group, folder) DO UPDATE SET mode=excluded.mode
            """,
            (tenant_id, group, folder, req.mode),
        )
    return {"ok": True, "tenant_id": tenant_id, "host_group": group, "folder": folder, "mode": req.mode}

@router.get("/folders/{host_group}")
def list_folder_rules(
    host_group: str,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    group = host_group.strip().lower()
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT folder, mode FROM blocked_folder_rules WHERE tenant_id=? AND host_group=? ORDER BY folder ASC",
            (tenant_id, group),
        ).fetchall()
    return {"host_group": group, "folders": [{"folder": r[0], "mode": r[1]} for r in rows]}
