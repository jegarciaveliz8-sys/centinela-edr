import os
import sqlite3
import subprocess
import time
from fastapi import APIRouter, Depends
from server.auth import require_admin
from pydantic import BaseModel

DB = os.getenv("CENTINELA_DB", "centinela.db")
router = APIRouter(prefix="/api/platform", tags=["platform"])

def init_platform() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS software_inventory (
                host_id TEXT NOT NULL,
                pkg TEXT NOT NULL,
                version TEXT NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY (host_id, pkg)
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS usb_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                host_id TEXT NOT NULL,
                vendor_id TEXT,
                product_id TEXT,
                action TEXT
            )
        """)

init_platform()

class InventoryReport(BaseModel):
    host_id: str
    packages: list[dict]

class USBReport(BaseModel):
    host_id: str
    vendor_id: str
    product_id: str
    action: str

@router.post("/inventory")
def save_inventory(rep: InventoryReport, _admin: str = Depends(require_admin)) -> dict:
    now = time.time()
    with sqlite3.connect(DB) as c:
        c.executemany(
            "INSERT OR REPLACE INTO software_inventory (host_id, pkg, version, updated_at) VALUES (?,?,?,?)",
            [(rep.host_id, p["name"], p["version"], now) for p in rep.packages],
        )
    return {"ok": True, "saved": len(rep.packages)}

@router.post("/usb")
def log_usb(ev: USBReport, _admin: str = Depends(require_admin)) -> dict:
    with sqlite3.connect(DB) as c:
        c.execute(
            "INSERT INTO usb_events (ts, host_id, vendor_id, product_id, action) VALUES (?,?,?,?,?)",
            (time.time(), ev.host_id, ev.vendor_id, ev.product_id, ev.action),
        )
    return {"ok": True}

def collect_local_packages() -> list[dict]:
    out = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
        text=True,
        timeout=10,
    )
    return [
        {"name": line.split("\t")[0], "version": line.split("\t")[1]}
        for line in out.splitlines()
        if "\t" in line
    ]
