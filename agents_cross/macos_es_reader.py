import json
import os
import socket
import ssl
import subprocess
import time
import urllib.request
from agents_cross.macos_es_adapter import normalize_es_event

HOST_ID = socket.gethostname()
INGEST_URL = os.getenv("CENTINELA_INGEST_URL", "https://centinela-server:8443/api/ingest")
CA_FILE = os.getenv("CENTINELA_CA_FILE", "")
CERT_FILE = os.getenv("CENTINELA_CERT_FILE", "")
KEY_FILE = os.getenv("CENTINELA_KEY_FILE", "")

def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=CA_FILE or None)
    if CERT_FILE and KEY_FILE:
        ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    return ctx

def parse_eslogger_line(line: str, host_id: str = HOST_ID) -> dict | None:
    line = line.strip()
    if not line:
        return None
    obj = json.loads(line)
    proc = obj.get("process", {})
    exe_info = proc.get("executable", {})
    audit = proc.get("audit_token", {})
    raw = {
        "pid": audit.get("pid", obj.get("pid", 0)),
        "ppid": proc.get("ppid", obj.get("ppid", 0)),
        "euid": audit.get("euid", obj.get("euid", 0)),
        "executable_path": exe_info.get("path", obj.get("executable_path", "")),
        "cdhash_sha256": proc.get("cdhash", obj.get("cdhash_sha256", "")),
    }
    return normalize_es_event(host_id, raw)

def send_events(events: list[dict]) -> None:
    if not events:
        return
    body = json.dumps({"host_id": HOST_ID, "events": events}).encode("utf-8")
    req = urllib.request.Request(
        INGEST_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, context=_ssl_context(), timeout=5):
        pass

def stream_eslogger() -> None:
    proc = subprocess.Popen(
        ["eslogger", "exec"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    batch: list[dict] = []
    last_flush = time.monotonic()
    assert proc.stdout is not None
    for line in proc.stdout:
        ev = parse_eslogger_line(line, HOST_ID)
        if ev:
            batch.append(ev)
        if len(batch) >= 100 or (batch and (time.monotonic() - last_flush) >= 1.0):
            try:
                send_events(batch)
            except Exception:
                pass
            batch.clear()
            last_flush = time.monotonic()

if __name__ == "__main__":
    stream_eslogger()
