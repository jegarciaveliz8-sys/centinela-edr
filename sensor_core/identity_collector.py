import re
import subprocess

FAILED_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)")

def parse_ssh_lines(lines: list[str]) -> list[dict]:
    events: list[dict] = []
    for line in lines:
        m_fail = FAILED_RE.search(line)
        if m_fail:
            events.append({"user": m_fail.group(1), "src_ip": m_fail.group(2), "outcome": "failed"})
            continue
        m_ok = ACCEPTED_RE.search(line)
        if m_ok:
            events.append({"user": m_ok.group(1), "src_ip": m_ok.group(2), "outcome": "accepted"})
    return events

def collect_ssh_events(since: str = "5 min ago") -> list[dict]:
    try:
        out = subprocess.check_output(
            ["journalctl", "-u", "ssh", "-u", "sshd", "--since", since, "--no-pager"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return parse_ssh_lines(out.splitlines())
    except Exception:
        return []

def collect_running_containers() -> list[dict]:
    try:
        out = subprocess.check_output(
            ["docker", "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except Exception:
        return []
    items: list[dict] = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            cid, name, image = parts
            items.append({"id": cid[:12], "name": name, "image": image, "cgroup_id": f"docker-{cid}.scope"})
    return items
