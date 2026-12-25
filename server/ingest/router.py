import os
import sqlite3
import time
from fastapi import APIRouter, BackgroundTasks
from pydantic import BaseModel
from server.correlator.engine import IOACorrelator
from server.correlator.soar import run_playbook
from server.ingest.intel import check_hash_reputation, init_intel, scan_yara_file

DB = os.getenv("CENTINELA_DB", "centinela.db")
RETENTION_SEC = 30 * 86400

router = APIRouter(prefix="/api", tags=["ingest"])
correlator = IOACorrelator()

def init_store() -> None:
    init_intel()
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS telemetry_graph (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                host_id TEXT NOT NULL,
                cgroup_id INTEGER,
                process_guid TEXT,
                parent_guid TEXT,
                pid INTEGER,
                ppid INTEGER,
                uid INTEGER,
                kind INTEGER,
                comm TEXT,
                path TEXT,
                dst_ip TEXT,
                dst_port INTEGER,
                sha256 TEXT
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_tg_guid ON telemetry_graph(host_id, process_guid)")
        c.execute("""
            CREATE TABLE IF NOT EXISTS ioa_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                host_id TEXT NOT NULL,
                technique TEXT NOT NULL,
                rule TEXT NOT NULL,
                severity TEXT NOT NULL,
                detail TEXT NOT NULL,
                process_guid TEXT
            )
        """)

init_store()

def _async_enrich_and_respond(host_id: str, events: list[dict], initial_alerts: list[dict]) -> None:
    now = time.time()
    extra_alerts: list[dict] = list(initial_alerts)
    for ev in events:
        sha = ev.get("sha256", "")
        path = ev.get("path", "")
        if sha and check_hash_reputation(sha) >= 3:
            extra_alerts.append({
                "host_id": host_id,
                "technique": "T1204.002",
                "rule": "THREAT_INTEL_MALICIOUS_HASH",
                "severity": "CRITICAL",
                "detail": f"Hash malicioso en {ev.get('comm')} ({sha[:12]}...)",
                "process_guid": ev.get("process_guid"),
            })
        if ev.get("kind") in (1, 3) and path:
            yara_hits = scan_yara_file(path)
            if yara_hits:
                extra_alerts.append({
                    "host_id": host_id,
                    "technique": "T1027",
                    "rule": f"YARA_{yara_hits[0]}",
                    "severity": "CRITICAL",
                    "detail": f"Reglas YARA activadas ({', '.join(yara_hits)}) en {path}",
                    "process_guid": ev.get("process_guid"),
                })

    if extra_alerts:
        with sqlite3.connect(DB) as c:
            c.executemany("""
                INSERT INTO ioa_alerts (ts, host_id, technique, rule, severity, detail, process_guid)
                VALUES (?,?,?,?,?,?,?)
            """, [(now, a["host_id"], a["technique"], a["rule"], a["severity"], a["detail"], a.get("process_guid", "")) for a in extra_alerts])
        for alert in extra_alerts:
            run_playbook(alert)

class IngestBatch(BaseModel):
    host_id: str
    events: list[dict]

@router.post("/ingest")
def ingest_events(batch: IngestBatch, bg: BackgroundTasks) -> dict:
    now = time.time()
    triggered: list[dict] = []
    rows = []

    for ev in batch.events:
        hits = correlator.evaluate(batch.host_id, ev)
        triggered.extend(hits)
        rows.append((
            now, batch.host_id, int(ev.get("cgroup_id", 0)),
            ev.get("process_guid", ""), ev.get("parent_guid", ""),
            int(ev.get("pid", 0)), int(ev.get("ppid", 0)),
            int(ev.get("uid", 0)), int(ev.get("kind", 0)),
            ev.get("comm", ""), ev.get("path", ""),
            ev.get("dst_ip", ""), int(ev.get("dst_port", 0)), ev.get("sha256", ""),
        ))

    with sqlite3.connect(DB) as c:
        c.executemany("""
            INSERT INTO telemetry_graph
            (ts, host_id, cgroup_id, process_guid, parent_guid, pid, ppid, uid, kind, comm, path, dst_ip, dst_port, sha256)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, rows)
        c.execute("DELETE FROM telemetry_graph WHERE ts < ?", (now - RETENTION_SEC,))

    bg.add_task(_async_enrich_and_respond, batch.host_id, batch.events, triggered)
    return {
        "host_id": batch.host_id,
        "accepted": len(batch.events),
        "alerts_triggered": len(triggered),
    }

@router.get("/ingest/alerts")
def list_ioa_alerts(limit: int = 50) -> dict:
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT ts, host_id, technique, rule, severity, detail, process_guid FROM ioa_alerts ORDER BY id DESC LIMIT ?",
            (min(limit, 500),),
        ).fetchall()
    return {
        "count": len(rows),
        "alerts": [
            {"ts": r[0], "host_id": r[1], "technique": r[2], "rule": r[3], "severity": r[4], "detail": r[5], "process_guid": r[6]}
            for r in rows
        ],
    }

@router.get("/graph/{host_id}/{process_guid}")
def process_lineage(host_id: str, process_guid: str) -> dict:
    with sqlite3.connect(DB) as c:
        rows = c.execute(
            "SELECT ts, kind, pid, ppid, comm, path, dst_ip, dst_port, sha256 FROM telemetry_graph WHERE host_id=? AND (process_guid=? OR parent_guid=?) ORDER BY ts ASC",
            (host_id, process_guid, process_guid),
        ).fetchall()
    return {"host_id": host_id, "process_guid": process_guid, "nodes": rows}
