import hashlib
import json
import os
import random
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HOST_ID = socket.gethostname()
INGEST_URL = os.getenv("CENTINELA_INGEST_URL", "https://centinela-server:8443/api/ingest")
SPOOL_DIR = Path(os.getenv("CENTINELA_SPOOL_DIR", "/var/lib/centinela/spool"))
SPOOL_DIR.mkdir(parents=True, exist_ok=True)

DRAIN_CONCURRENCY = max(1, int(os.getenv("CENTINELA_DRAIN_CONCURRENCY", "3")))
DRAIN_BATCH_LIMIT = max(1, int(os.getenv("CENTINELA_DRAIN_BATCH_LIMIT", "50")))
MAX_RETRIES = max(0, int(os.getenv("CENTINELA_MAX_RETRIES", "5")))
BASE_DELAY = float(os.getenv("CENTINELA_BACKOFF_BASE", "0.5"))
MAX_DELAY = float(os.getenv("CENTINELA_BACKOFF_MAX", "30.0"))
REQUEST_TIMEOUT = float(os.getenv("CENTINELA_REQUEST_TIMEOUT", "15.0"))

HASH_CACHE: dict[tuple[int, int], str] = {}


def build_ssl_context() -> ssl.SSLContext:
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


ctx = build_ssl_context()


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


def _normalize_batch(raw: object, fallback_id: str) -> tuple[str, dict]:
    if isinstance(raw, dict) and "events" in raw:
        host_id = str(raw.get("host_id") or HOST_ID)
        events = raw.get("events") or []
        batch_id = str(raw.get("batch_id") or fallback_id)
    elif isinstance(raw, list):
        host_id = HOST_ID
        events = raw
        batch_id = fallback_id
    else:
        raise ValueError("Unsupported batch payload format")

    if not batch_id:
        canonical = json.dumps({"host_id": host_id, "events": events}, sort_keys=True, default=str).encode("utf-8")
        batch_id = hashlib.sha256(canonical).hexdigest()

    return batch_id, {"batch_id": batch_id, "host_id": host_id, "events": events}


def _compute_backoff(attempt: int, retry_after: str | None) -> float:
    if retry_after:
        try:
            return min(MAX_DELAY, max(0.05, float(retry_after))) + random.uniform(0.05, 0.35)
        except ValueError:
            pass
    exp = min(MAX_DELAY, BASE_DELAY * (2**attempt))
    return random.uniform(0.0, exp)


def _post_once(batch_id: str, payload_bytes: bytes) -> tuple[bool, int, str | None]:
    headers = {
        "Content-Type": "application/json",
        "X-Idempotency-Key": batch_id,
    }
    api_token = os.getenv("CENTINELA_TOKEN", "")
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"

    req = urllib.request.Request(INGEST_URL, data=payload_bytes, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=REQUEST_TIMEOUT) as resp:
            return True, resp.status, resp.headers.get("Retry-After")
    except urllib.error.HTTPError as exc:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        return False, exc.code, retry_after
    except urllib.error.URLError as exc:
        print(f"[forwarder] batch={batch_id} net_error={exc.reason}", file=sys.stderr)
        return False, 0, None
    except Exception as exc:
        print(f"[forwarder] batch={batch_id} err={type(exc).__name__}:{exc}", file=sys.stderr)
        return False, 0, None


def send_batch(batch: list[dict] | dict, batch_id: str | None = None) -> bool:
    fallback_id = batch_id or ""
    idem_id, payload_obj = _normalize_batch(batch, fallback_id)
    payload_bytes = json.dumps(payload_obj, separators=(",", ":"), default=str).encode("utf-8")

    for attempt in range(MAX_RETRIES + 1):
        ok, status, retry_after = _post_once(idem_id, payload_bytes)
        if ok or (200 <= status < 300):
            return True
        if 400 <= status < 500 and status != 429:
            return False
        if attempt == MAX_RETRIES:
            return False
        time.sleep(_compute_backoff(attempt, retry_after))
    return False


def _drain_one_file(path: Path) -> tuple[Path, bool]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        ok = send_batch(raw, batch_id=path.name)
        return path, ok
    except Exception as exc:
        print(f"[forwarder] file={path.name} drain_err={type(exc).__name__}:{exc}", file=sys.stderr)
        return path, False


def flush_spool(limit: int = DRAIN_BATCH_LIMIT, concurrency: int = DRAIN_CONCURRENCY) -> dict[str, int]:
    files = sorted(SPOOL_DIR.glob("batch_*.json"))[:limit]
    stats = {"attempted": len(files), "sent": 0, "failed": 0}
    if not files:
        return stats

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(_drain_one_file, p) for p in files]
        for fut in as_completed(futures):
            path, ok = fut.result()
            if ok:
                path.unlink(missing_ok=True)
                stats["sent"] += 1
            else:
                stats["failed"] += 1
    return stats


if __name__ == "__main__":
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
            batch_id = f"live_{int(time.time() * 1_000_000)}_{HOST_ID}"
            if not send_batch(batch, batch_id=batch_id):
                out = SPOOL_DIR / f"batch_{int(time.time() * 1_000_000)}.json"
                out.write_text(
                    json.dumps({"batch_id": batch_id, "host_id": HOST_ID, "events": batch}),
                    encoding="utf-8",
                )
            batch.clear()
            last_flush = time.monotonic()
