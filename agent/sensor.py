import hashlib, os, socket, subprocess, time, urllib3
urllib3.disable_warnings()
from urllib.parse import urlparse
import psutil, requests

SRV = os.getenv("CENTINELA_SERVER", "http://127.0.0.1:8000")
HDR = {"Authorization": "Bearer token-lab-cambia-esto"}
HOST = socket.gethostname()
SAFE_PIDS = {1, os.getpid()}

def sha256(p):
    try:
        if not p or not os.path.isfile(p): return "N/A"
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for b in iter(lambda: f.read(65536), b""): h.update(b)
        return h.hexdigest()
    except: return "N/A"

def get_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except: return "127.0.0.1"

def send(t, d):
    d["host_ip"] = get_ip()
    try: requests.post(f"{SRV}/events", json={"host_id": HOST, "event_type": t, "data": d}, headers=HDR, timeout=2, verify=False)
    except: pass

def exec_cmd(c):
    act, tgt = c.get("action"), str(c.get("target", ""))
    sip = urlparse(SRV).hostname or "127.0.0.1"
    if act == "kill":
        try:
            pid = int(tgt)
            if pid > 100 and pid not in SAFE_PIDS:
                psutil.Process(pid).kill()
                print(f"[NGAV] Proceso terminado PID {pid}")
        except: pass
    elif act == "rtr":
        try:
            r = subprocess.run(tgt, shell=True, capture_output=True, text=True, timeout=10)
            out = (r.stdout + r.stderr).strip() or "(Sin salida)"
        except Exception as e: out = str(e)
        send("rtr_output", {"command": tgt, "output": out})
    elif act == "block_ip" and tgt not in {"127.0.0.1", sip}:
        subprocess.run(["iptables", "-A", "INPUT", "-s", tgt, "-j", "DROP"], check=False)
        subprocess.run(["iptables", "-A", "OUTPUT", "-d", tgt, "-j", "DROP"], check=False)
    elif act == "isolate":
        for d in ["127.0.0.1", sip]:
            subprocess.run(["iptables", "-A", "OUTPUT", "-d", d, "-j", "ACCEPT"], check=False)
            subprocess.run(["iptables", "-A", "INPUT", "-s", d, "-j", "ACCEPT"], check=False)
        subprocess.run(["iptables", "-P", "OUTPUT", "DROP"], check=False)
        subprocess.run(["iptables", "-P", "INPUT", "DROP"], check=False)
    elif act == "unisolate":
        subprocess.run(["iptables", "-P", "OUTPUT", "ACCEPT"], check=False)
        subprocess.run(["iptables", "-P", "INPUT", "ACCEPT"], check=False)
        subprocess.run(["iptables", "-F"], check=False)

def run():
    pids = {p.pid for p in psutil.process_iter()}
    conns = set()
    files = {f: os.path.getmtime(f) for f in ["/etc/passwd", "/etc/hosts"] if os.path.exists(f)}
    send("heartbeat", {"status": "online"})
    print(f"Sensor Centinela v4.0 activo en [{HOST}] -> {SRV}")
    while True:
        for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
            pid = p.info["pid"]
            if pid not in pids:
                pids.add(pid)
                ppid = p.info.get("ppid")
                try: pname = psutil.Process(ppid).name() if ppid else "kernel"
                except: pname = "terminado"
                send("process", {"pid": pid, "ppid": ppid, "parent_name": pname, "name": p.info.get("name"),
                                 "cmdline": " ".join(p.info.get("cmdline") or []), "sha256": sha256(p.info.get("exe"))})
        for c in psutil.net_connections(kind="inet"):
            if c.raddr and c.status == "ESTABLISHED":
                k = (c.pid, c.raddr.ip, c.raddr.port)
                if k not in conns:
                    conns.add(k)
                    send("connection", {"pid": c.pid, "remote_ip": c.raddr.ip, "remote_port": c.raddr.port})
        for f, mt in list(files.items()):
            if os.path.exists(f) and os.path.getmtime(f) != mt:
                files[f] = os.path.getmtime(f)
                send("file_change", {"file": f})
        try:
            r = requests.get(f"{SRV}/commands/{HOST}", headers=HDR, timeout=2, verify=False)
            if r.status_code == 200:
                for cmd in r.json().get("commands", []): exec_cmd(cmd)
        except: pass
        time.sleep(0.3)

if __name__ == "__main__":
    run()
