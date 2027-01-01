import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request

DB = os.getenv("CENTINELA_DB", "centinela.db")
WEBHOOK_URL = os.getenv("CENTINELA_WEBHOOK_URL", "")
AUTO_QUARANTINE = os.getenv("CENTINELA_SOAR_AUTO_QUARANTINE", "0") == "1"
COOLDOWN_SEC = int(os.getenv("CENTINELA_SOAR_COOLDOWN_SEC", "300"))
PROTECTED_HOSTS = {
    h.strip()
    for h in os.getenv("CENTINELA_PROTECTED_HOSTS", "").split(",")
    if h.strip()
}
_LAST_RUN: dict[tuple[str, str], float] = {}


def init_soar() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS soar_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                host_id TEXT NOT NULL,
                rule TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            )
        """)
        cols = {row[1] for row in c.execute("PRAGMA table_info(soar_actions)").fetchall()}
        if "detail" not in cols:
            c.execute("ALTER TABLE soar_actions ADD COLUMN detail TEXT NOT NULL DEFAULT ''")


init_soar()


def _record_actions(ts: float, host_id: str, rule: str, entries: list[tuple[str, str]]) -> None:
    with sqlite3.connect(DB) as c:
        c.executemany(
            "INSERT INTO soar_actions (ts, host_id, rule, action, detail) VALUES (?,?,?,?,?)",
            [(ts, host_id, rule, action, detail) for action, detail in entries],
        )


def run_playbook(alert: dict) -> list[str]:
    if alert.get("severity") != "CRITICAL":
        return []
    now = time.time()
    host_id = str(alert.get("host_id", "unknown"))
    rule = str(alert.get("rule", "UNKNOWN"))
    key = (host_id, rule)

    if (now - _LAST_RUN.get(key, 0.0)) < COOLDOWN_SEC:
        _record_actions(now, host_id, rule, [("SUPPRESSED_COOLDOWN", f"window={COOLDOWN_SEC}s")])
        return ["SUPPRESSED_COOLDOWN"]

    if host_id in PROTECTED_HOSTS:
        _record_actions(now, host_id, rule, [("BLOCKED_PROTECTED_HOST", "host in CENTINELA_PROTECTED_HOSTS")])
        return ["BLOCKED_PROTECTED_HOST"]

    _LAST_RUN[key] = now
    entries: list[tuple[str, str]] = []

    if AUTO_QUARANTINE:
        entries.append(("QUEUE_QUARANTINE", "auto_quarantine=enabled"))
    else:
        entries.append(("DRY_RUN_QUARANTINE", "auto_quarantine=disabled"))

    if WEBHOOK_URL:
        try:
            body = json.dumps(alert).encode("utf-8")
            req = urllib.request.Request(
                WEBHOOK_URL,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                entries.append(("WEBHOOK_SENT", f"status={resp.status}"))
        except urllib.error.HTTPError as exc:
            print(f"[soar] host={host_id} rule={rule} webhook_http={exc.code}", file=sys.stderr)
            entries.append(("WEBHOOK_FAILED", f"http={exc.code}"))
        except Exception as exc:
            print(f"[soar] host={host_id} rule={rule} webhook_err={type(exc).__name__}:{exc}", file=sys.stderr)
            entries.append(("WEBHOOK_FAILED", type(exc).__name__))

    _record_actions(now, host_id, rule, entries)
    return [action for action, _ in entries]
