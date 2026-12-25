import time
from collections import defaultdict, deque

WEB_PARENTS = {"nginx", "apache2", "httpd", "php-fpm", "gunicorn", "uvicorn"}
SHELL_BINS = {"/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash"}
WINDOW_SEC = 120.0

class IOACorrelator:
    def __init__(self) -> None:
        self._buckets: dict[tuple[str, int], deque[tuple[float, dict]]] = defaultdict(deque)

    def evaluate(self, host_id: str, ev: dict) -> list[dict]:
        now = time.monotonic()
        alerts: list[dict] = []
        kind = ev.get("kind")
        comm = ev.get("comm", "")
        path = ev.get("path", "")

        if kind == 3:
            alerts.append({
                "host_id": host_id,
                "technique": "T1620 / T1574.006",
                "rule": "LSM_SYNC_BLOCK",
                "severity": "CRITICAL",
                "detail": f"Bloqueo sincrono en kernel para {comm} -> {path}",
                "process_guid": ev.get("process_guid"),
            })

        if kind == 4:
            alerts.append({
                "host_id": host_id,
                "technique": "T1055.008",
                "rule": "PTRACE_PROCESS_INJECTION",
                "severity": "HIGH",
                "detail": f"{comm} (pid {ev.get('pid')}) invoco ptrace sobre pid {ev.get('dst_ip')}",
                "process_guid": ev.get("process_guid"),
            })

        key = (host_id, int(ev.get("ppid", 0)))
        q = self._buckets[key]
        q.append((now, ev))
        while q and (now - q[0][0]) > WINDOW_SEC:
            q.popleft()

        saw_web_shell = any(
            item.get("kind") == 1
            and item.get("comm") in WEB_PARENTS
            and item.get("path") in SHELL_BINS
            for _, item in q
        )
        saw_outbound = any(
            item.get("kind") == 2 and item.get("dst_ip") not in ("0.0.0.0", "127.0.0.1")
            for _, item in q
        )
        if saw_web_shell and saw_outbound:
            alerts.append({
                "host_id": host_id,
                "technique": "T1505.003",
                "rule": "WEBSHELL_SHELL_TO_NETWORK",
                "severity": "CRITICAL",
                "detail": f"Cadena detectada en {host_id}: proceso web -> shell -> red ({ev.get('dst_ip')}:{ev.get('dst_port')})",
                "process_guid": ev.get("process_guid"),
            })
            q.clear()

        return alerts
