import os
import sqlite3
import time
import uuid
from fastapi import APIRouter, Depends
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/stix", tags=["stix"])

def _to_stix_pattern(ioc_type: str, value: str) -> str:
    if ioc_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{value}']"
    if ioc_type == "ipv4":
        return f"[ipv4-addr:value = '{value}']"
    return f"[domain-name:value = '{value}']"

@router.get("/bundle")
def export_stix_bundle(
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    now = time.time()
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT ioc_type, value, action, severity FROM custom_iocs WHERE tenant_id=? AND expires_at > ?",
            (tenant_id, now),
        ).fetchall()
    objects = [
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "pattern_type": "stix",
            "pattern": _to_stix_pattern(r[0], r[1]),
            "labels": [r[2], r[3].lower()],
        }
        for r in rows
    ]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
