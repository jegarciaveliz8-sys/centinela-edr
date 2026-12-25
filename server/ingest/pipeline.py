import json
import os
import urllib.request

KAFKA_BOOTSTRAP = os.getenv("CENTINELA_KAFKA_BOOTSTRAP", "")
KAFKA_TOPIC = os.getenv("CENTINELA_KAFKA_TOPIC", "centinela.telemetry.raw")
CLICKHOUSE_URL = os.getenv("CENTINELA_CLICKHOUSE_URL", "")
CLICKHOUSE_USER = os.getenv("CENTINELA_CH_USER", "centinela")
CLICKHOUSE_PASSWORD = os.getenv("CENTINELA_CH_PASSWORD", "")

def publish_to_bus(tenant_id: str, host_id: str, events: list[dict]) -> bool:
    if not KAFKA_BOOTSTRAP:
        return False
    try:
        from kafka import KafkaProducer
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_BOOTSTRAP.split(","),
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            key_serializer=lambda k: k.encode("utf-8"),
        )
        producer.send(
            KAFKA_TOPIC,
            key=f"{tenant_id}:{host_id}",
            value={"tenant_id": tenant_id, "host_id": host_id, "events": events},
        )
        producer.flush(timeout=3)
        producer.close(timeout=3)
        return True
    except Exception:
        return False

def write_clickhouse_batch(tenant_id: str, host_id: str, events: list[dict]) -> bool:
    if not CLICKHOUSE_URL or not events:
        return False
    lines = []
    for ev in events:
        row = {
            "tenant_id": tenant_id,
            "host_id": host_id,
            "cgroup_id": int(ev.get("cgroup_id", 0)),
            "process_guid": (ev.get("process_guid", "") or "").ljust(64, "0")[:64],
            "parent_guid": (ev.get("parent_guid", "") or "").ljust(64, "0")[:64],
            "pid": int(ev.get("pid", 0)),
            "ppid": int(ev.get("ppid", 0)),
            "uid": int(ev.get("uid", 0)),
            "kind": int(ev.get("kind", 0)),
            "comm": ev.get("comm", ""),
            "path": ev.get("path", ""),
            "dst_ip": ev.get("dst_ip", ""),
            "dst_port": int(ev.get("dst_port", 0)),
            "sha256": ev.get("sha256", ""),
        }
        lines.append(json.dumps(row))
    body = ("\n".join(lines) + "\n").encode("utf-8")
    url = f"{CLICKHOUSE_URL.rstrip('/')}/?query=INSERT%20INTO%20telemetry_events_mt%20FORMAT%20JSONEachRow"
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("X-ClickHouse-User", CLICKHOUSE_USER)
    if CLICKHOUSE_PASSWORD:
        req.add_header("X-ClickHouse-Key", CLICKHOUSE_PASSWORD)
    try:
        with urllib.request.urlopen(req, timeout=4):
            return True
    except Exception:
        return False
