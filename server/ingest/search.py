import os
import sqlite3
from fastapi import APIRouter, Depends, Query
from server.auth import require_admin

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/search", tags=["event-search"])

@router.get("/events")
def search_events(
    host_id: str | None = None,
    comm: str | None = None,
    dst_ip: str | None = None,
    sha256: str | None = None,
    kind: int | None = None,
    since_ts: float | None = None,
    until_ts: float | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    _admin: str = Depends(require_admin),
) -> dict:
    clauses: list[str] = []
    params: list[object] = []

    if host_id:
        clauses.append("host_id = ?")
        params.append(host_id)
    if comm:
        clauses.append("comm = ?")
        params.append(comm)
    if dst_ip:
        clauses.append("dst_ip = ?")
        params.append(dst_ip)
    if sha256:
        clauses.append("sha256 = ?")
        params.append(sha256.strip().lower())
    if kind is not None:
        clauses.append("kind = ?")
        params.append(kind)
    if since_ts is not None:
        clauses.append("ts >= ?")
        params.append(since_ts)
    if until_ts is not None:
        clauses.append("ts <= ?")
        params.append(until_ts)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    with sqlite3.connect(DB) as c:
        rows = c.execute(
            f"""
            SELECT ts, host_id, cgroup_id, process_guid, parent_guid,
                   pid, ppid, uid, kind, comm, path, dst_ip, dst_port, sha256
            FROM telemetry_graph
            {where_sql}
            ORDER BY ts DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    return {
        "count": len(rows),
        "events": [
            {
                "ts": r[0],
                "host_id": r[1],
                "cgroup_id": r[2],
                "process_guid": r[3],
                "parent_guid": r[4],
                "pid": r[5],
                "ppid": r[6],
                "uid": r[7],
                "kind": r[8],
                "comm": r[9],
                "path": r[10],
                "dst_ip": r[11],
                "dst_port": r[12],
                "sha256": r[13],
            }
            for r in rows
        ],
    }
