import hashlib
import json
import os
import sqlite3
import time
from fastapi import APIRouter, BackgroundTasks, Depends, Header
from pydantic import BaseModel
from server.correlator.anomaly import shadow_rarity_score
from server.correlator.suppression import (
    should_suppress_alert,
    purge_expired_suppressions,
)
from server.correlator.lineage import get_process_lineage
from server.correlator.engine import IOACorrelator
from server.correlator.exclusions import is_excluded
from server.correlator.incidents import attach_alert_to_incident
from server.correlator.soar import run_playbook
from server.ingest.custom_iocs import match_custom_ioc
from server.ingest.intel import check_hash_reputation, init_intel, scan_yara_file
from server.ingest.pipeline import publish_to_bus, write_clickhouse_batch
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
RETENTION_SEC = 30 * 86400

router = APIRouter(prefix="/api", tags=["ingest"])
correlator = IOACorrelator()

def init_store() -> None:
    init_intel()
    with sqlite3.connect(DB) as c:
        c.execute("PRAGMA journal_mode=WAL;")
        c.execute("PRAGMA busy_timeout=5000;")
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
        c.execute("""
            CREATE TABLE IF NOT EXISTS processed_batches (
                batch_id TEXT PRIMARY KEY,
                host_id TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                received_at REAL NOT NULL
            )
        """)

init_store()

def _async_enrich_and_respond(
    tenant_id: str,
    host_id: str,
    events: list[dict],
    initial_alerts: list[dict],
) -> None:
    now = time.time()
    candidates: list[dict] = list(initial_alerts)

    for ev in events:
        sha = ev.get("sha256", "")
        path = ev.get("path", "")
        dst_ip = ev.get("dst_ip", "")
        comm = ev.get("comm", "")

        if comm and path:
            shadow_rarity_score(tenant_id, comm, path)

        for ioc_type, val in (("sha256", sha), ("ipv4", dst_ip)):
            hit = match_custom_ioc(tenant_id, ioc_type, val)
            if hit:
                candidates.append({
                    "host_id": host_id,
                    "technique": "T1204" if ioc_type == "sha256" else "T1071",
                    "rule": f"CUSTOM_IOC_{ioc_type.upper()}",
                    "severity": hit["severity"],
                    "detail": f"IOC ({hit['action']}) coincidente: {hit['value']}",
                    "process_guid": ev.get("process_guid"),
                    "path": path,
                    "sha256": sha,
                })

        if sha and check_hash_reputation(sha) >= 3:
            candidates.append({
                "host_id": host_id,
                "technique": "T1204.002",
                "rule": "THREAT_INTEL_MALICIOUS_HASH",
                "severity": "CRITICAL",
                "detail": f"Hash malicioso en {comm} ({sha[:12]}...)",
                "process_guid": ev.get("process_guid"),
                "path": path,
                "sha256": sha,
            })

        if ev.get("kind") in (1, 3) and path:
            yara_hits = scan_yara_file(path)
            if yara_hits:
                candidates.append({
                    "host_id": host_id,
                    "technique": "T1027",
                    "rule": f"YARA_{yara_hits[0]}",
                    "severity": "CRITICAL",
                    "detail": f"Reglas YARA activadas ({', '.join(yara_hits)}) en {path}",
                    "process_guid": ev.get("process_guid"),
                    "path": path,
                    "sha256": sha,
                })

    filtered = [
        a for a in candidates
        if not is_excluded(
            tenant_id,
            a["rule"],
            path=a.get("path", ""),
            sha256=a.get("sha256", ""),
        )
    ]

    if filtered:
        with sqlite3.connect(DB) as c:
            c.execute("PRAGMA busy_timeout=5000;")
            rows_to_insert = []
            alerts_to_insert = []
            for a in filtered:
                guid = a.get("process_guid", "")
                if should_suppress_alert(
                    c,
                    tenant_id,
                    a["host_id"],
                    a["rule"],
                    guid,
                    cooldown_sec=300.0,
                    now=now,
                ):
                    continue
                alerts_to_insert.append(a)
                rows_to_insert.append((
                    now,
                    a["host_id"],
                    a["technique"],
                    a["rule"],
                    a["severity"],
                    a["detail"],
                    guid,
                ))
            if rows_to_insert:
                c.executemany("""
                    INSERT INTO ioa_alerts (ts, host_id, technique, rule, severity, detail, process_guid)
                    VALUES (?,?,?,?,?,?,?)
                """, rows_to_insert)
            filtered = alerts_to_insert
        for alert in filtered:
            attach_alert_to_incident(tenant_id, host_id, alert["technique"], alert["severity"])
            run_playbook(alert)

    publish_to_bus(tenant_id, host_id, events)
    write_clickhouse_batch(tenant_id, host_id, events)

class IngestBatch(BaseModel):
    batch_id: str | None = None
    host_id: str
    events: list[dict]

PURGE_INTERVAL_SEC = float(os.getenv("CENTINELA_PURGE_INTERVAL_SEC", "3600"))
PURGE_BATCH_LIMIT = int(os.getenv("CENTINELA_PURGE_BATCH_LIMIT", "5000"))
_LAST_PURGE_MONO = 0.0


def purge_expired_telemetry(db_path: str = DB, now_ts: float | None = None, force: bool = False) -> int:
    global _LAST_PURGE_MONO
    mono = time.monotonic()
    if not force and (mono - _LAST_PURGE_MONO) < PURGE_INTERVAL_SEC:
        return 0
    _LAST_PURGE_MONO = mono

    cutoff = (now_ts if now_ts is not None else time.time()) - RETENTION_SEC
    with sqlite3.connect(db_path, timeout=15.0) as c:
        c.execute("PRAGMA busy_timeout=5000;")
        cur = c.execute(
            """
            DELETE FROM telemetry_graph
            WHERE rowid IN (
                SELECT rowid FROM telemetry_graph
                WHERE ts < ?
                LIMIT ?
            )
            """,
            (cutoff, PURGE_BATCH_LIMIT),
        )
        c.execute(
            "DELETE FROM processed_batches WHERE received_at < ?",
            (cutoff,),
        )
        return cur.rowcount if cur.rowcount is not None else 0


@router.post("/ingest")
def ingest_events(
    batch: IngestBatch,
    bg: BackgroundTasks,
    tenant_id: str = Depends(resolve_tenant),
    x_idempotency_key: str | None = Header(default=None),
) -> dict:
    now = time.time()
    idem_key = (
        batch.batch_id
        or x_idempotency_key
        or hashlib.sha256(
            json.dumps(
                {"host_id": batch.host_id, "events": batch.events},
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        ).hexdigest()
    )

    triggered: list[dict] = []
    rows = []

    for ev in batch.events:
        hits = correlator.evaluate(batch.host_id, ev)
        for h in hits:
            h.setdefault("path", ev.get("path", ""))
            h.setdefault("sha256", ev.get("sha256", ""))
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
        c.execute("PRAGMA busy_timeout=5000;")
        cur = c.execute(
            """
            INSERT OR IGNORE INTO processed_batches (batch_id, host_id, event_count, received_at)
            VALUES (?, ?, ?, ?)
            """,
            (idem_key, batch.host_id, len(batch.events), now),
        )
        if cur.rowcount == 0:
            c.commit()
            return {
                "tenant_id": tenant_id,
                "host_id": batch.host_id,
                "batch_id": idem_key,
                "accepted": 0,
                "duplicate": True,
                "alerts_triggered": 0,
            }
        c.executemany("""
            INSERT INTO telemetry_graph
            (ts, host_id, cgroup_id, process_guid, parent_guid, pid, ppid, uid, kind, comm, path, dst_ip, dst_port, sha256)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, rows)
        bg.add_task(purge_expired_telemetry, DB, now, False)

    bg.add_task(_async_enrich_and_respond, tenant_id, batch.host_id, batch.events, triggered)
    return {
        "tenant_id": tenant_id,
        "host_id": batch.host_id,
        "batch_id": idem_key,
        "accepted": len(batch.events),
        "duplicate": False,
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
