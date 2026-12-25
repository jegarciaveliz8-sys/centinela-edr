import hashlib
import time

def normalize_es_event(host_id: str, raw: dict) -> dict:
    pid = int(raw.get("pid", 0))
    ppid = int(raw.get("ppid", 0))
    path = raw.get("executable_path", "")
    comm = path.rsplit("/", 1)[-1][:16]
    return {
        "ts_ns": int(time.time_ns()),
        "cgroup_id": 0,
        "process_guid": hashlib.sha256(f"{host_id}:{pid}:{comm}".encode()).hexdigest(),
        "parent_guid": hashlib.sha256(f"{host_id}:{ppid}".encode()).hexdigest(),
        "pid": pid,
        "ppid": ppid,
        "uid": int(raw.get("euid", 0)),
        "kind": 1,
        "comm": comm,
        "path": path,
        "dst_ip": raw.get("remote_ip", "0.0.0.0"),
        "dst_port": int(raw.get("remote_port", 0)),
        "sha256": raw.get("cdhash_sha256", "").lower(),
    }
