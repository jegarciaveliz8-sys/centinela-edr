import time
from collections import defaultdict, deque

WEB_PARENTS = {"nginx", "apache2", "httpd", "php-fpm", "gunicorn", "uvicorn"}
SHELL_BINS = {"/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash"}
LOOPBACK_IPS = {"0.0.0.0", "127.0.0.1", "::1"}
WINDOW_SEC = 120.0
COOLDOWN_SEC = 300.0
RULE_VERSION = "1.1.0"


class IOACorrelator:
    def __init__(self, cooldown_sec: float = COOLDOWN_SEC) -> None:
        self._buckets: dict[tuple[str, int], deque[tuple[float, dict]]] = defaultdict(deque)
        self._cooldown_sec = cooldown_sec
        self._last_alert_ts: dict[tuple[str, str, str], float] = {}

    def _allow_alert(self, now: float, host_id: str, rule: str, process_guid: str | None) -> bool:
        key = (host_id, rule, process_guid or "")
        last = self._last_alert_ts.get(key)
        if last is not None and (now - last) < self._cooldown_sec:
            return False
        self._last_alert_ts[key] = now
        if len(self._last_alert_ts) > 10000:
            cutoff = now - (self._cooldown_sec * 4)
            self._last_alert_ts = {k: v for k, v in self._last_alert_ts.items() if v >= cutoff}
        return True

    def evaluate(self, host_id: str, ev: dict) -> list[dict]:
        now = time.monotonic()
        alerts: list[dict] = []
        kind = ev.get("kind")
        comm = ev.get("comm", "")
        path = ev.get("path", "")
        process_guid = ev.get("process_guid")

        if kind == 3 and self._allow_alert(now, host_id, "LSM_SYNC_BLOCK", process_guid):
            alerts.append({
                "host_id": host_id,
                "technique": "T1620 / T1574.006",
                "rule": "LSM_SYNC_BLOCK",
                "rule_version": RULE_VERSION,
                "severity": "CRITICAL",
                "detail": f"Bloqueo sincrono en kernel para {comm} -> {path}",
                "process_guid": process_guid,
            })

        if kind == 4 and self._allow_alert(now, host_id, "PTRACE_PROCESS_INJECTION", process_guid):
            alerts.append({
                "host_id": host_id,
                "technique": "T1055.008",
                "rule": "PTRACE_PROCESS_INJECTION",
                "rule_version": RULE_VERSION,
                "severity": "HIGH",
                "detail": f"{comm} (pid {ev.get('pid')}) invoco ptrace sobre pid {ev.get('dst_ip')}",
                "process_guid": process_guid,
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
            item.get("kind") == 2 and item.get("dst_ip") not in LOOPBACK_IPS
            for _, item in q
        )
        if (
            saw_web_shell
            and saw_outbound
            and self._allow_alert(now, host_id, "WEBSHELL_SHELL_TO_NETWORK", process_guid)
        ):
            alerts.append({
                "host_id": host_id,
                "technique": "T1505.003",
                "rule": "WEBSHELL_SHELL_TO_NETWORK",
                "rule_version": RULE_VERSION,
                "severity": "CRITICAL",
                "detail": f"Cadena detectada en {host_id}: proceso web -> shell -> red ({ev.get('dst_ip')}:{ev.get('dst_port')})",
                "process_guid": process_guid,
            })
            q.clear()

        return alerts
