import json
import os
import sqlite3
import time
import urllib.request

DB = os.getenv("CENTINELA_DB", "centinela.db")
WEBHOOK_URL = os.getenv("CENTINELA_WEBHOOK_URL", "")
AUTO_QUARANTINE = os.getenv("CENTINELA_SOAR_AUTO_QUARANTINE", "0") == "1"
COOLDOWN_SEC = int(os.getenv("CENTINELA_SOAR_COOLDOWN_SEC", "300"))
_LAST_RUN: dict[tuple[str, str], float] = {}

def init_soar() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS soar_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                host_id TEXT NOT NULL,
                rule TEXT NOT NULL,
                action TEXT NOT NULL
            )
        """)

init_soar()

def run_playbook(alert: dict) -> list[str]:
    if alert.get("severity") != "CRITICAL":
        return []
    now = time.time()
    host_id = alert.get("host_id", "unknown")
    rule = alert.get("rule", "UNKNOWN")
    key = (host_id, rule)
    if (now - _LAST_RUN.get(key, 0.0)) < COOLDOWN_SEC:
        return ["SUPPRESSED_COOLDOWN"]
    _LAST_RUN[key] = now

    actions: list[str] = ["QUEUE_QUARANTINE" if AUTO_QUARANTINE else "DRY_RUN_QUARANTINE"]
    if WEBHOOK_URL:
        try:
            body = json.dumps(alert).encode("utf-8")
            req = urllib.request.Request(
                WEBHOOK_URL,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=3)
            actions.append("WEBHOOK_SENT")
        except Exception:
            actions.append("WEBHOOK_FAILED")

    with sqlite3.connect(DB) as c:
        c.executemany(
            "INSERT INTO soar_actions (ts, host_id, rule, action) VALUES (?,?,?,?)",
            [(now, host_id, rule, act) for act in actions],
        )
    return actions
