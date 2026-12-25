import json, os, secrets, sqlite3
from datetime import datetime, timezone
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

app = FastAPI()
security = HTTPBasic()
templates = Jinja2Templates(directory="server/templates")
TOKEN = os.getenv("CENTINELA_TOKEN", "token-lab-cambia-esto")
WEB_USER = os.getenv("CENTINELA_USER", "admin")
WEB_PASS = os.getenv("CENTINELA_PASS", "Centinela2026!")
DB = "centinela.db"
CMDS, HOSTS = {}, {}

def init_db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, host TEXT, type TEXT, ts TEXT, data TEXT, alert TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY, rtype TEXT, pat TEXT, desc TEXT, kill INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS rtr (id INTEGER PRIMARY KEY, host TEXT, cmd TEXT, out TEXT, ts TEXT)")
    if c.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0:
        c.executemany("INSERT INTO rules (rtype, pat, desc, kill) VALUES (?,?,?,?)", [
            ("proc_name", "nc", "Netcat detectado", 0),
            ("proc_name", "sleep", "Proceso de prueba Sleep", 0),
            ("cmdline", "/dev/tcp/", "Reverse Shell Bash", 1)
        ])
    c.commit(); c.close()

init_db()

class Event(BaseModel):
    host_id: str; event_type: str; data: dict

class CmdReq(BaseModel):
    host_id: str; action: str; target: str = ""

class RuleReq(BaseModel):
    rule_type: str; pattern: str; description: str; auto_kill: bool = False

def check_web(creds: HTTPBasicCredentials = Depends(security)):
    u_ok = secrets.compare_digest(creds.username, WEB_USER)
    p_ok = secrets.compare_digest(creds.password, WEB_PASS)
    if not (u_ok and p_ok):
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Basic"})
    return creds.username

def check_token(h: str | None):
    if h != f"Bearer {TOKEN}": raise HTTPException(401)

@app.get("/", response_class=HTMLResponse)
def index(req: Request, user: str = Depends(check_web)):
    return templates.TemplateResponse(request=req, name="index.html")

@app.get("/health")
def health(user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    cnt = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]; c.close()
    return {"events_count": cnt, "hosts": HOSTS}

@app.post("/events")
def post_event(ev: Event, authorization: str | None = Header(default=None)):
    check_token(authorization)
    ts = datetime.now(timezone.utc).isoformat()
    HOSTS[ev.host_id] = {"last_seen": ts, "ip": ev.data.get("host_ip", "N/A"), "isolated": HOSTS.get(ev.host_id, {}).get("isolated", False)}
    alert = ""
    c = sqlite3.connect(DB)
    if ev.event_type == "process":
        name, cmd, sha = (ev.data.get("name") or "").lower(), (ev.data.get("cmdline") or "").lower(), (ev.data.get("sha256") or "").lower()
        for rt, pat, desc, kill in c.execute("SELECT rtype, pat, desc, kill FROM rules"):
            p = pat.lower()
            if (rt == "proc_name" and name == p) or (rt == "cmdline" and p in cmd) or (rt == "sha256" and sha == p):
                alert = f"{desc} {'[AUTO-KILL]' if kill else ''}"
                if kill and ev.data.get("pid"): CMDS.setdefault(ev.host_id, []).append({"action": "kill", "target": str(ev.data["pid"])})
                break
    elif ev.event_type == "connection" and ev.data.get("remote_port") in {4444, 1337, 9001}:
        alert = f"Puerto C2 sospechoso: {ev.data.get('remote_ip')}:{ev.data.get('remote_port')}"
    elif ev.event_type == "file_change":
        alert = f"Archivo crítico alterado: {ev.data.get('file')}"
    elif ev.event_type == "rtr_output":
        c.execute("INSERT INTO rtr (host, cmd, out, ts) VALUES (?,?,?,?)", (ev.host_id, ev.data.get("command"), ev.data.get("output"), ts))
    if ev.event_type not in {"heartbeat", "rtr_output"}:
        c.execute("INSERT INTO events (host, type, ts, data, alert) VALUES (?,?,?,?,?)", (ev.host_id, ev.event_type, ts, json.dumps(ev.data), alert))
    c.commit(); c.close()
    return {"ok": True}

@app.post("/commands")
def add_cmd(req: CmdReq, authorization: str | None = Header(default=None)):
    check_token(authorization)
    if req.action == "isolate" and req.host_id in HOSTS: HOSTS[req.host_id]["isolated"] = True
    elif req.action == "unisolate" and req.host_id in HOSTS: HOSTS[req.host_id]["isolated"] = False
    CMDS.setdefault(req.host_id, []).append({"action": req.action, "target": req.target})
    return {"ok": True}

@app.get("/commands/{host_id}")
def get_cmds(host_id: str, authorization: str | None = Header(default=None)):
    check_token(authorization)
    HOSTS.setdefault(host_id, {})["last_seen"] = datetime.now(timezone.utc).isoformat()
    return {"commands": CMDS.pop(host_id, [])}

@app.get("/alerts")
def alerts(user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    rows = c.execute("SELECT host, type, ts, data, alert FROM events WHERE alert != '' ORDER BY id DESC LIMIT 40").fetchall(); c.close()
    return [{"host_id": r[0], "event_type": r[1], "timestamp": r[2], "data": json.loads(r[3]), "alert_msg": r[4]} for r in rows]

@app.get("/rules")
def get_rules(user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    rows = c.execute("SELECT id, rtype, pat, desc, kill FROM rules ORDER BY id DESC").fetchall(); c.close()
    return [{"id": r[0], "rule_type": r[1], "pattern": r[2], "description": r[3], "auto_kill": bool(r[4])} for r in rows]

@app.post("/rules")
def post_rule(r: RuleReq, authorization: str | None = Header(default=None)):
    check_token(authorization)
    c = sqlite3.connect(DB)
    c.execute("INSERT INTO rules (rtype, pat, desc, kill) VALUES (?,?,?,?)", (r.rule_type, r.pattern, r.description, int(r.auto_kill)))
    c.commit(); c.close()
    return {"ok": True}

@app.delete("/rules/{rid}")
def del_rule(rid: int, authorization: str | None = Header(default=None)):
    check_token(authorization)
    c = sqlite3.connect(DB); c.execute("DELETE FROM rules WHERE id=?", (rid,)); c.commit(); c.close()
    return {"ok": True}

@app.get("/rtr/{host_id}")
def get_rtr(host_id: str, user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    rows = c.execute("SELECT cmd, out, ts FROM rtr WHERE host=? ORDER BY id DESC LIMIT 15", (host_id,)).fetchall(); c.close()
    return [{"command": r[0], "output": r[1], "timestamp": r[2]} for r in rows]

@app.get("/agent/sensor.py", response_class=PlainTextResponse)
def download_sensor():
    with open("agent/sensor.py", "r") as f:
        return f.read()

@app.get("/install.sh", response_class=PlainTextResponse)
def install_script(req: Request):
    srv_url = f"https://{req.headers.get('host')}"
    return f"""#!/bin/bash
set -e
echo "[*] Instalando Centinela EDR Sensor..."
mkdir -p /opt/centinela_edr
python3 -m venv /opt/centinela_edr/.venv
/opt/centinela_edr/.venv/bin/pip install -q psutil requests
curl -sk "{srv_url}/agent/sensor.py" -o /opt/centinela_edr/sensor.py
cat << 'UNIT' > /etc/systemd/system/centinela-sensor.service
[Unit]
Description=Centinela EDR Sensor
After=network.target
[Service]
Type=simple
User=root
Environment="CENTINELA_SERVER={srv_url}"
ExecStart=/opt/centinela_edr/.venv/bin/python /opt/centinela_edr/sensor.py
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now centinela-sensor.service
echo "[+] Sensor instalado y reportando a {srv_url}"
"""
