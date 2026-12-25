import math
import os
import sqlite3

DB = os.getenv("CENTINELA_DB", "centinela.db")

def init_anomaly() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS process_baselines (
                tenant_id TEXT NOT NULL,
                comm TEXT NOT NULL,
                path TEXT NOT NULL,
                seen_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (tenant_id, comm, path)
            )
        """)

init_anomaly()

def shadow_rarity_score(tenant_id: str, comm: str, path: str) -> float:
    with sqlite3.connect(DB) as c:
        row = c.execute(
            "SELECT seen_count FROM process_baselines WHERE tenant_id=? AND comm=? AND path=?",
            (tenant_id, comm, path),
        ).fetchone()
        count = (row[0] if row else 0) + 1
        c.execute(
            """
            INSERT INTO process_baselines (tenant_id, comm, path, seen_count)
            VALUES (?,?,?,?)
            ON CONFLICT(tenant_id, comm, path) DO UPDATE SET seen_count=excluded.seen_count
            """,
            (tenant_id, comm, path, count),
        )
    return round(1.0 / (1.0 + math.log(count)), 4)
