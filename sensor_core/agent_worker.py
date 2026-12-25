import base64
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
from sensor_core.folder_sync import apply_folder_rules
from sensor_core.identity_collector import collect_running_containers, collect_ssh_events

HOST_ID = socket.gethostname()
HOST_GROUP = os.getenv("CENTINELA_HOST_GROUP", "default")
BASE_URL = os.getenv("CENTINELA_BASE_URL", "https://centinela-server:8443")
SERVER_IP = os.getenv("CENTINELA_SERVER_IP", "127.0.0.1")
SPOOL_DIR = Path(os.getenv("CENTINELA_SPOOL_DIR", "/var/lib/centinela/spool"))
API_USER = os.getenv("CENTINELA_USER", "admin")
API_PASS = os.getenv("CENTINELA_PASS", "")
SAFE_BINS = {"ps", "ss", "ls", "cat", "sha256sum", "uname", "id", "kill", "quarantine"}
TELEMETRY_INTERVAL_SEC = 60.0
_LAST_SYNC = 0.0
_APPLIED_FOLDERS: dict[str, str] = {}

def _get_ssl_context() -> ssl.SSLContext:
    disable_mtls = os.getenv("CENTINELA_DISABLE_MTLS", "0") == "1"
    ca_file = os.getenv("CENTINELA_CA_FILE", "pki/ca.crt")
    cert_file = os.getenv("CENTINELA_CERT_FILE", "pki/agent-01.crt")
    key_file = os.getenv("CENTINELA_KEY_FILE", "pki/agent-01.key")

    if not disable_mtls and os.path.exists(ca_file):
        ctx = ssl.create_default_context(cafile=ca_file)
        if os.path.exists(cert_file) and os.path.exists(key_file):
            ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
        return ctx
    return ssl.create_default_context()

def _auth_headers(has_body: bool) -> dict[str, str]:
    headers: dict[str, str] = {}
    if has_body:
        headers["Content-Type"] = "application/json"
    if API_PASS:
        raw = f"{API_USER}:{API_PASS}".encode("utf-8")
        headers["Authorization"] = f"Basic {base64.b64encode(raw).decode('ascii')}"
    return headers

def _req(path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers=_auth_headers(data is not None),
        method="POST" if data is not None else "GET",
    )
    with urllib.request.urlopen(req, context=_get_ssl_context(), timeout=4) as resp:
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

def sync_identity_and_containers() -> dict:
    ssh_events = collect_ssh_events(since="1 min ago")
    for ev in ssh_events:
        _req("/api/identity/auth", {"host_id": HOST_ID, **ev})
    containers = collect_running_containers()
    if containers:
        _req("/api/identity/containers", {"host_id": HOST_ID, "containers": containers})
    return {"ssh": len(ssh_events), "containers": len(containers)}

def sync_folder_policies() -> dict[str, str]:
    global _APPLIED_FOLDERS
    resp = _req(f"/api/policies/folders/{HOST_GROUP}")
    _APPLIED_FOLDERS = apply_folder_rules(resp.get("folders", []), _APPLIED_FOLDERS)
    return _APPLIED_FOLDERS

def loop_once() -> None:
    global _LAST_SYNC
    spool_count = len(list(SPOOL_DIR.glob("batch_*.json"))) if SPOOL_DIR.exists() else 0
    _req(f"/api/rtr/health/{HOST_ID}", {
        "kernel": platform.release(),
        "spool_files": spool_count,
        "ringbuf_drops": 0,
    })
    now = time.monotonic()
    if (now - _LAST_SYNC) >= TELEMETRY_INTERVAL_SEC:
        sync_identity_and_containers()
        sync_folder_policies()
        _LAST_SYNC = now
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
