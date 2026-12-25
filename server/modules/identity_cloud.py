import os
import sqlite3
import time
from collections import defaultdict, deque
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from server.auth import require_admin

DB = os.getenv("CENTINELA_DB", "centinela.db")
BRUTE_WINDOW_SEC = 120.0
BRUTE_THRESHOLD = 5
_FAILED_LOGINS: dict[tuple[str, str], deque[float]] = defaultdict(deque)

router = APIRouter(prefix="/api/identity", tags=["identity-cloud"])

def init_identity_cloud() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                host_id TEXT NOT NULL,
                user TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                outcome TEXT NOT NULL,
                alert TEXT DEFAULT ''
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS container_inventory (
                host_id TEXT NOT NULL,
                container_id TEXT NOT NULL,
                name TEXT NOT NULL,
                image TEXT NOT NULL,
                cgroup_id TEXT DEFAULT '',
                updated_at REAL NOT NULL,
                PRIMARY KEY (host_id, container_id)
            )
        """)

init_identity_cloud()

class AuthEvent(BaseModel):
    host_id: str
    user: str
    src_ip: str
    outcome: str  # "failed" | "accepted"

class ContainerBatch(BaseModel):
    host_id: str
    containers: list[dict]

@router.post("/auth")
def ingest_auth(ev: AuthEvent, _admin: str = Depends(require_admin)) -> dict:
    now = time.time()
    alert = ""
    if ev.outcome == "failed":
        q = _FAILED_LOGINS[(ev.host_id, ev.src_ip)]
        q.append(now)
        while q and (now - q[0]) > BRUTE_WINDOW_SEC:
            q.popleft()
        if len(q) >= BRUTE_THRESHOLD:
            alert = f"T1110.001 SSH Brute Force desde {ev.src_ip} ({len(q)} intentos)"

    with sqlite3.connect(DB) as c:
        c.execute(
            "INSERT INTO auth_events (ts, host_id, user, src_ip, outcome, alert) VALUES (?,?,?,?,?,?)",
            (now, ev.host_id, ev.user, ev.src_ip, ev.outcome, alert),
        )
    return {"ok": True, "alert": alert}

@router.post("/containers")
def sync_containers(batch: ContainerBatch, _admin: str = Depends(require_admin)) -> dict:
    now = time.time()
    with sqlite3.connect(DB) as c:
        c.executemany(
            """
            INSERT OR REPLACE INTO container_inventory
            (host_id, container_id, name, image, cgroup_id, updated_at)
            VALUES (?,?,?,?,?,?)
            """,
            [
                (
                    batch.host_id,
                    item["id"],
                    item["name"],
                    item["image"],
                    str(item.get("cgroup_id", "")),
                    now,
                )
                for item in batch.containers
            ],
        )
    return {"ok": True, "saved": len(batch.containers)}
