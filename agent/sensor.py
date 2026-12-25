import hashlib, os, socket, subprocess, threading, time, urllib3
from urllib.parse import urlparse
import psutil, requests

urllib3.disable_warnings()
SRV = os.getenv("CENTINELA_SERVER", "https://127.0.0.1:8443")
HDR = {"Authorization": f"Bearer {os.getenv('CENTINELA_TOKEN', 'token-lab-cambia-esto')}"}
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

def start_ebpf_kernel_hook():
    try:
        from bcc import BPF
        bpf_code = """
        #include <uapi/linux/ptrace.h>
        #include <linux/sched.h>
        struct data_t { u32 pid; u32 ppid; char comm[TASK_COMM_LEN]; char fname[128]; };
        BPF_PERF_OUTPUT(events);
        TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
            struct data_t data = {};
            struct task_struct *task = (struct task_struct *)bpf_get_current_task();
            data.pid = bpf_get_current_pid_tgid() >> 32;
            data.ppid = task->real_parent->tgid;
            bpf_get_current_comm(&data.comm, sizeof(data.comm));
            bpf_probe_read_user_str(&data.fname, sizeof(data.fname), args->filename);
            events.perf_submit(args, &data, sizeof(data));
            return 0;
        }
        """
        b = BPF(text=bpf_code)
        def handle_event(cpu, data, size):
            ev = b["events"].event(data)
            pid, ppid = ev.pid, ev.ppid
            if pid in SAFE_PIDS: return
            fname = ev.fname.decode("utf-8", "replace")
            name = os.path.basename(fname) or ev.comm.decode("utf-8", "replace")
            try:
                p = psutil.Process(pid)
                cmdline = " ".join(p.cmdline()) or fname
                env_str = " ".join(f"{k}={v}" for k, v in p.environ().items() if "PRELOAD" in k.upper())
            except:
                cmdline, env_str = fname, ""
            try: pname = psutil.Process(ppid).name()
            except: pname = "kernel/efímero"
            send("process", {
                "source": "eBPF-KERNEL", "pid": pid, "ppid": ppid, "parent_name": pname,
                "name": name, "exe": fname, "cmdline": cmdline, "env": env_str, "sha256": sha256(fname)
            })
        b["events"].open_perf_buffer(handle_event)
        print("[+] Sonda eBPF inyectada en el Kernel de Linux (sys_enter_execve activo)")
        while True:
            b.perf_buffer_poll()
    except Exception as e:
        print(f"[!] eBPF no disponible ({e}), operando en modo espacio de usuario.")

def exec_cmd(c):
    act, tgt = c.get("action"), str(c.get("target", ""))
    sip = urlparse(SRV).hostname or "127.0.0.1"
    if act == "kill":
        try:
            pid = int(tgt)
            if pid > 100 and pid not in SAFE_PIDS:
                psutil.Process(pid).kill()
                print(f"[NGAV] Amenaza bloqueada y terminada PID {pid}")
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
    elif act == "disable_tamper":
        set_tamper_protection(False)
    elif act == "enable_tamper":
        set_tamper_protection(True)
    elif act == "unisolate":
        subprocess.run(["iptables", "-P", "OUTPUT", "ACCEPT"], check=False)
        subprocess.run(["iptables", "-P", "INPUT", "ACCEPT"], check=False)
        subprocess.run(["iptables", "-F"], check=False)

def run():
    threading.Thread(target=start_ebpf_kernel_hook, daemon=True).start()
    conns = set()
    files = {f: os.path.getmtime(f) for f in ["/etc/passwd", "/etc/hosts"] if os.path.exists(f)}
    send("heartbeat", {"status": "online"})
    print(f"Sensor Centinela EDR v6.0 activo en [{HOST}] -> {SRV}")
    while True:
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
        time.sleep(0.5)

if __name__ == "__main__":
    run()

def set_tamper_protection(enable: bool):
    flag = "+i" if enable else "-i"
    target_file = os.path.abspath(__file__)
    subprocess.run(["chattr", flag, target_file], check=False)
    if os.path.exists("/etc/systemd/system/centinela-sensor.service"):
        subprocess.run(["chattr", flag, "/etc/systemd/system/centinela-sensor.service"], check=False)
    print(f"[TAMPER PROTECTION] Autodefensa de archivos {'ACTIVADA (+i)' if enable else 'DESACTIVADA (-i)'}")

# Activar autoprotección al iniciar
set_tamper_protection(True)
