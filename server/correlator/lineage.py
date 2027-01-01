import sqlite3


def get_process_lineage(
    conn: sqlite3.Connection,
    tenant_id: str,
    host_id: str,
    process_guid: str,
    max_depth: int = 8,
) -> list[dict]:
    """Reconstruye la cadena de ancestros (hijo -> padre) desde telemetry_graph."""
    chain: list[dict] = []
    seen: set[str] = set()
    current = (process_guid or "").strip()

    for _ in range(max_depth):
        if not current or current in seen:
            break
        seen.add(current)

        row = conn.execute(
            """
            SELECT process_guid, parent_guid, comm, path, pid, ppid, uid, kind, sha256, ts
            FROM telemetry_graph
            WHERE tenant_id = ? AND host_id = ? AND process_guid = ?
            ORDER BY ts DESC, id DESC
            LIMIT 1
            """,
            (tenant_id, host_id, current),
        ).fetchone()

        if row is None:
            break

        chain.append(
            {
                "process_guid": row[0],
                "parent_guid": row[1],
                "comm": row[2],
                "path": row[3],
                "pid": row[4],
                "ppid": row[5],
                "uid": row[6],
                "kind": row[7],
                "sha256": row[8],
                "ts": row[9],
            }
        )
        current = (row[1] or "").strip()

    return chain
