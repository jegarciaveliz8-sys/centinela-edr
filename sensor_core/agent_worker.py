import json
import os
import platform
import shlex
import socket
import ssl
import subprocess
import time
import urllib.request
from pathlib import Path

HOST_ID = socket.gethostname()
BASE_URL = os.getenv("CENTINELA_BASE_URL", "https://centinela-server:8443")
SERVER_IP = os.getenv("CENTINELA_SERVER_IP", "127.0.0.1")
SPOOL_DIR = Path(os.getenv("CENTINELA_SPOOL_DIR", "/var/lib/centinela/spool"))
SAFE_BINS = {"ps", "ss", "ls", "cat", "sha256sum", "uname", "id", "kill", "quarantine"}

ctx = ssl.create_default_context(cafile="pki/ca.crt")
ctx.load_cert_chain(certfile="pki/agent-01.crt", keyfile="pki/agent-01.key")

def _req(path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, context=ctx, timeout=4) as resp:
        return json.loads(resp.read().decode("utf-8"))

def run_safe(cmdline: str) -> tuple[str, str]:
    parts = shlex.split(cmdline.strip())
    if not parts or parts[0] not in SAFE_BINS:
        return "BLOCKED", "Binario fuera de lista blanca"
    if parts[0] == "quarantine":
        mode = parts[1] if len(parts) > 1 and parts[1] in ("on", "off") else "on"
        cmd = ["./deploy/quarantine.sh", SERVER_IP, mode]
    else:
        cmd = parts
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=8)
        return "DONE", out
    except Exception as exc:
        return "ERROR", str(exc)

def loop_once() -> None:
    spool_count = len(list(SPOOL_DIR.glob("batch_*.json"))) if SPOOL_DIR.exists() else 0
    _req(f"/api/rtr/health/{HOST_ID}", {
        "kernel": platform.release(),
        "spool_files": spool_count,
        "ringbuf_drops": 0,
    })
    polled = _req(f"/api/rtr/poll/{HOST_ID}")
    for item in polled.get("commands", []):
        status, output = run_safe(item["command"])
        _req("/api/rtr/result", {"audit_id": item["id"], "status": status, "output": output})

if __name__ == "__main__":
    while True:
        try:
            loop_once()
        except Exception:
            pass
        time.sleep(5)
