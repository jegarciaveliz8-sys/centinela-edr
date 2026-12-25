import hashlib
import json
import os
import socket
import ssl
import sys
import time
import urllib.request
from pathlib import Path

HOST_ID = socket.gethostname()
INGEST_URL = os.getenv("CENTINELA_INGEST_URL", "https://centinela-server:8443/api/ingest")
SPOOL_DIR = Path(os.getenv("CENTINELA_SPOOL_DIR", "/var/lib/centinela/spool"))
SPOOL_DIR.mkdir(parents=True, exist_ok=True)

HASH_CACHE: dict[tuple[int, int], str] = {}

ctx = ssl.create_default_context(cafile="pki/ca.crt")
ctx.load_cert_chain(certfile="pki/agent-01.crt", keyfile="pki/agent-01.key")

def sha256_cached(path: str) -> str:
    if not path or not path.startswith("/"):
        return ""
    try:
        st = os.stat(path)
        key = (st.st_ino, st.st_mtime_ns)
        if key in HASH_CACHE:
            return HASH_CACHE[key]
        if st.st_size > 64 * 1024 * 1024:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()
        if len(HASH_CACHE) > 4096:
            HASH_CACHE.clear()
        HASH_CACHE[key] = digest
        return digest
    except OSError:
        return ""

def send_batch(batch: list[dict]) -> bool:
    payload = json.dumps({"host_id": HOST_ID, "events": batch}).encode("utf-8")
    req = urllib.request.Request(
        INGEST_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=3):
            return True
    except Exception:
        return False

def flush_spool() -> None:
    for f in sorted(SPOOL_DIR.glob("batch_*.json"))[:10]:
        batch = json.loads(f.read_text(encoding="utf-8"))
        if send_batch(batch):
            f.unlink(missing_ok=True)
        else:
            break

batch: list[dict] = []
last_flush = time.monotonic()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    ev = json.loads(line)
    ev["process_guid"] = hashlib.sha256(f"{HOST_ID}:{ev['pid']}:{ev['comm']}".encode()).hexdigest()
    ev["parent_guid"] = hashlib.sha256(f"{HOST_ID}:{ev['ppid']}".encode()).hexdigest()
    ev["sha256"] = sha256_cached(ev.get("path", "")) if ev.get("kind") in (1, 3) else ""
    batch.append(ev)

    if len(batch) >= 200 or (time.monotonic() - last_flush) >= 0.5:
        flush_spool()
        if not send_batch(batch):
            out = SPOOL_DIR / f"batch_{int(time.time() * 1_000_000)}.json"
            out.write_text(json.dumps(batch), encoding="utf-8")
        batch.clear()
        last_flush = time.monotonic()
