import hashlib
import json
import os
import sqlite3
from pathlib import Path
from fastapi import APIRouter, Depends
from server.auth import require_admin

DB = os.getenv("CENTINELA_DB", "centinela.db")
VAULT_DIR = Path(os.getenv("CENTINELA_VAULT_DIR", "/var/lib/centinela/evidence"))
router = APIRouter(prefix="/api/evidence", tags=["evidence"])

@router.post("/bundle/{host_id}/{process_guid}")
def export_evidence_bundle(
    host_id: str,
    process_guid: str,
    _admin: str = Depends(require_admin),
) -> dict:
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            """
            SELECT ts, kind, pid, ppid, comm, path, dst_ip, dst_port, sha256
            FROM telemetry_graph
            WHERE host_id=? AND (process_guid=? OR parent_guid=?)
            ORDER BY ts ASC
            """,
            (host_id, process_guid, process_guid),
        ).fetchall()

    lines = [
        json.dumps({
            "ts": r[0], "kind": r[1], "pid": r[2], "ppid": r[3],
            "comm": r[4], "path": r[5], "dst_ip": r[6], "dst_port": r[7], "sha256": r[8],
        })
        for r in rows
    ]
    payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    out_file = VAULT_DIR / f"{host_id}_{process_guid[:16]}.jsonl"
    out_file.write_bytes(payload)
    return {"ok": True, "file": str(out_file), "events": len(rows), "bundle_sha256": digest}
