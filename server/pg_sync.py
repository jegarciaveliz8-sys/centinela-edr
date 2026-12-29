import os
import sqlite3
import tempfile
import threading
import time
from fastapi import APIRouter, Depends
from server.auth import require_admin

PG_DSN = os.getenv("CENTINELA_PG_DSN", "")
DB_PATH = os.getenv("CENTINELA_DB", "centinela.db")
SNAPSHOT_ID = os.getenv("CENTINELA_SNAPSHOT_ID", "primary")
SYNC_INTERVAL_SEC = int(os.getenv("CENTINELA_PG_SYNC_SEC", "30"))

router = APIRouter(prefix="/api/ops", tags=["ops-storage"])

_STATUS: dict[str, object] = {
    "pg_configured": bool(PG_DSN),
    "last_restore_ts": None,
    "last_push_ts": None,
    "last_push_bytes": 0,
    "last_error": "",
}

def _ensure_table(conn) -> None:
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS centinela_snapshots (
                id TEXT PRIMARY KEY,
                db_bytes BYTEA NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

def restore_from_postgres() -> bool:
    if not PG_DSN:
        return False
    import psycopg2
    with psycopg2.connect(PG_DSN) as conn:
        conn.autocommit = True
        _ensure_table(conn)
        with conn.cursor() as cur:
            cur.execute("SELECT db_bytes FROM centinela_snapshots WHERE id = %s", (SNAPSHOT_ID,))
            row = cur.fetchone()
    if not row or not row[0]:
        return False
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    tmp_path = f"{DB_PATH}.restore"
    with open(tmp_path, "wb") as fh:
        fh.write(bytes(row[0]))
    os.replace(tmp_path, DB_PATH)
    _STATUS["last_restore_ts"] = time.time()
    _STATUS["last_error"] = ""
    return True

def push_to_postgres() -> bool:
    if not PG_DSN or not os.path.exists(DB_PATH):
        return False
    import psycopg2

    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    backup_path = tmp.name
    tmp.close()

    sqlite_src = sqlite_dst = conn = None
    try:
        sqlite_src = sqlite3.connect(DB_PATH, timeout=10.0)
        sqlite_dst = sqlite3.connect(backup_path)
        sqlite_src.backup(sqlite_dst)
        sqlite_dst.close()
        sqlite_dst = None
        sqlite_src.close()
        sqlite_src = None

        with open(backup_path, "rb") as fh:
            data = fh.read()

        conn = psycopg2.connect(PG_DSN, connect_timeout=10)
        conn.autocommit = True
        _ensure_table(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO centinela_snapshots (id, db_bytes, updated_at)
                VALUES (%s, %s, NOW())
                ON CONFLICT (id) DO UPDATE SET
                    db_bytes = EXCLUDED.db_bytes,
                    updated_at = NOW()
                """,
                (SNAPSHOT_ID, psycopg2.Binary(data)),
            )

        _STATUS["last_push_ts"] = time.time()
        _STATUS["last_push_bytes"] = len(data)
        _STATUS["last_error"] = ""
        return True
    except Exception as exc:
        _STATUS["last_error"] = str(exc)[:200]
        return False
    finally:
        for handle in (sqlite_dst, sqlite_src, conn):
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass
        if os.path.exists(backup_path):
            try:
                os.remove(backup_path)
            except OSError:
                pass


def start_background_sync() -> None:
    _STATUS["pg_configured"] = bool(PG_DSN)
    if not PG_DSN:
        return
    try:
        restore_from_postgres()
    except Exception as exc:
        _STATUS["last_error"] = str(exc)[:200]

    def _loop() -> None:
        while True:
            time.sleep(SYNC_INTERVAL_SEC)
            try:
                push_to_postgres()
            except Exception as exc:
                _STATUS["last_error"] = str(exc)[:200]

    t = threading.Thread(target=_loop, daemon=True, name="centinela-pg-sync")
    t.start()

@router.get("/storage")
def storage_status(_admin: str = Depends(require_admin)) -> dict:
    return dict(_STATUS)

@router.get("/storage/backup")
def download_snapshot_backup(_admin: str = Depends(require_admin)):
    import sqlite3
    import tempfile
    from fastapi.responses import Response

    if not os.path.exists(DB_PATH):
        return Response(content=b"", status_code=404)
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        out_path = tmp.name
    try:
        src = sqlite3.connect(DB_PATH, timeout=5.0)
        dst = sqlite3.connect(out_path)
        try:
            src.backup(dst, pages=250, sleep=0.02)
        finally:
            dst.close()
            src.close()
        raw = open(out_path, "rb").read()
        return Response(
            content=raw,
            media_type="application/octet-stream",
            headers={"Content-Disposition": 'attachment; filename="centinela-backup.db"'},
        )
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)
