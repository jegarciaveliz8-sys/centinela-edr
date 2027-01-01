import sqlite3
import time


def should_suppress_alert(
    conn: sqlite3.Connection,
    tenant_id: str,
    host_id: str,
    rule: str,
    process_guid: str | None,
    cooldown_sec: float = 300.0,
    now: float | None = None,
) -> bool:
    """Devuelve True si la alerta debe suprimirse por cooldown persistente."""
    ts = now if now is not None else time.time()
    guid = process_guid or ""

    row = conn.execute(
        """
        SELECT last_alert_ts, suppressed_count
        FROM alert_suppression
        WHERE tenant_id = ? AND host_id = ? AND rule = ? AND process_guid = ?
        """,
        (tenant_id, host_id, rule, guid),
    ).fetchone()

    if row is not None and (ts - float(row[0])) < cooldown_sec:
        conn.execute(
            """
            UPDATE alert_suppression
            SET suppressed_count = suppressed_count + 1
            WHERE tenant_id = ? AND host_id = ? AND rule = ? AND process_guid = ?
            """,
            (tenant_id, host_id, rule, guid),
        )
        return True

    conn.execute(
        """
        INSERT INTO alert_suppression (
            tenant_id, host_id, rule, process_guid, last_alert_ts, suppressed_count
        )
        VALUES (?, ?, ?, ?, ?, 0)
        ON CONFLICT(tenant_id, host_id, rule, process_guid)
        DO UPDATE SET
            last_alert_ts = excluded.last_alert_ts,
            suppressed_count = 0
        """,
        (tenant_id, host_id, rule, guid, ts),
    )
    return False


def get_suppression_state(
    conn: sqlite3.Connection,
    tenant_id: str,
    host_id: str,
    rule: str,
    process_guid: str | None,
) -> dict | None:
    """Consulta el estado actual de supresión para auditoría o consola SOC."""
    guid = process_guid or ""
    row = conn.execute(
        """
        SELECT last_alert_ts, suppressed_count
        FROM alert_suppression
        WHERE tenant_id = ? AND host_id = ? AND rule = ? AND process_guid = ?
        """,
        (tenant_id, host_id, rule, guid),
    ).fetchone()
    if row is None:
        return None
    return {
        "tenant_id": tenant_id,
        "host_id": host_id,
        "rule": rule,
        "process_guid": guid,
        "last_alert_ts": float(row[0]),
        "suppressed_count": int(row[1]),
    }


def purge_expired_suppressions(
    conn: sqlite3.Connection,
    max_age_sec: float = 86400.0,
    now: float | None = None,
) -> int:
    """Elimina entradas viejas de supresión para mantener la tabla acotada."""
    ts = now if now is not None else time.time()
    cutoff = ts - max_age_sec
    cur = conn.execute(
        "DELETE FROM alert_suppression WHERE last_alert_ts < ?",
        (cutoff,),
    )
    return int(cur.rowcount or 0)
