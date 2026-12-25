import hashlib
import time

def normalize_etw_event(host_id: str, raw: dict) -> dict:
    pid = int(raw.get("ProcessId", 0))
    ppid = int(raw.get("ParentProcessId", 0))
    image = raw.get("ImageFileName", "")
    comm = image.rsplit("\\", 1)[-1][:16]
    return {
        "ts_ns": int(time.time_ns()),
        "cgroup_id": 0,
        "process_guid": hashlib.sha256(f"{host_id}:{pid}:{comm}".encode()).hexdigest(),
        "parent_guid": hashlib.sha256(f"{host_id}:{ppid}".encode()).hexdigest(),
        "pid": pid,
        "ppid": ppid,
        "uid": int(raw.get("IntegrityLevel", 0)),
        "kind": 1,
        "comm": comm,
        "path": image,
        "dst_ip": raw.get("DestinationIp", "0.0.0.0"),
        "dst_port": int(raw.get("DestinationPort", 0)),
        "sha256": raw.get("SHA256", "").lower(),
    }
