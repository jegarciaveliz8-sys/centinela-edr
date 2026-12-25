import os
import sqlite3
import time
from fastapi import APIRouter, Depends
from server.auth import require_admin
from server.tenant import resolve_tenant

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/reports", tags=["reporting"])

@router.get("/executive")
def executive_summary(
    hours: int = 24,
    _admin: str = Depends(require_admin),
    tenant_id: str = Depends(resolve_tenant),
) -> dict:
    cutoff = time.time() - (max(1, hours) * 3600)
    with sqlite3.connect(DB) as c:
        def _count(sql: str, params: tuple = ()) -> int:
            try:
                return int(c.execute(sql, params).fetchone()[0])
            except sqlite3.OperationalError:
                return 0

        alerts_total = _count("SELECT COUNT(*) FROM ioa_alerts WHERE ts >= ?", (cutoff,))
        alerts_critical = _count(
            "SELECT COUNT(*) FROM ioa_alerts WHERE ts >= ? AND severity='CRITICAL'",
            (cutoff,),
        )
        open_incidents = _count(
            "SELECT COUNT(*) FROM incidents WHERE tenant_id=? AND state='open'",
            (tenant_id,),
        )
        active_sensors = _count(
            "SELECT COUNT(*) FROM sensor_health WHERE ts >= ?",
            (cutoff,),
        )
        tracked_packages = _count("SELECT COUNT(*) FROM software_inventory")

    return {
        "tenant_id": tenant_id,
        "window_hours": max(1, hours),
        "alerts_total": alerts_total,
        "alerts_critical": alerts_critical,
        "open_incidents": open_incidents,
        "active_sensors": active_sensors,
        "tracked_packages": tracked_packages,
    }
