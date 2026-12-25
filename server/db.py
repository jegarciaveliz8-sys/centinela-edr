import os
import sqlite3

DB_BACKEND = os.getenv("CENTINELA_DB_BACKEND", "sqlite")
DB_PATH = os.getenv("CENTINELA_DB", "centinela.db")
PG_DSN = os.getenv("CENTINELA_PG_DSN", "")

def connect_sqlite(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or DB_PATH, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn
