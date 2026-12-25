import os
import sqlite3
import time
import requests

DB = os.getenv("CENTINELA_DB", "centinela.db")
VT_API_KEY = os.getenv("VT_API_KEY", "")
TTL_SEC = 86400
_YARA_CACHE: dict[str, object] = {}

def init_intel() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS intel_cache (
                sha256 TEXT PRIMARY KEY,
                malicious INTEGER NOT NULL,
                source TEXT NOT NULL,
                checked_at REAL NOT NULL
            )
        """)

def check_hash_reputation(sha256: str) -> int:
    if not sha256 or len(sha256) != 64:
        return 0
    now = time.time()
    with sqlite3.connect(DB) as c:
        row = c.execute(
            "SELECT malicious, checked_at FROM intel_cache WHERE sha256=?",
            (sha256,),
        ).fetchone()
        if row and (now - row[1]) < TTL_SEC:
            return int(row[0])

    malicious = 0
    if VT_API_KEY:
        try:
            r = requests.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": VT_API_KEY},
                timeout=5,
            )
            if r.status_code == 200:
                stats = r.json()["data"]["attributes"]["last_analysis_stats"]
                malicious = int(stats.get("malicious", 0))
        except Exception:
            return 0

    with sqlite3.connect(DB) as c:
        c.execute(
            "INSERT OR REPLACE INTO intel_cache (sha256, malicious, source, checked_at) VALUES (?,?,?,?)",
            (sha256, malicious, "vt_v3" if VT_API_KEY else "local", now),
        )
    return malicious

def scan_yara_file(path: str, rules_path: str = "rules/centinela.yar") -> list[str]:
    try:
        import yara
        if not os.path.exists(rules_path) or not os.path.exists(path):
            return []
        rules = _YARA_CACHE.get(rules_path)
        if rules is None:
            rules = yara.compile(filepath=rules_path)
            _YARA_CACHE[rules_path] = rules
        return [m.rule for m in rules.match(path, timeout=5)]
    except Exception:
        return []
