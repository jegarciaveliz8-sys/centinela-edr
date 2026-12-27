import json, os, secrets, sqlite3, requests
from datetime import datetime, timezone
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from server.ingest.router import router as ingest_router

app = FastAPI()
app.include_router(ingest_router)
security = HTTPBasic(auto_error=False)
templates = Jinja2Templates(directory="server/templates")

TOKEN = os.getenv("CENTINELA_TOKEN") or secrets.token_urlsafe(32)
WEB_USER = os.getenv("CENTINELA_USER", "admin")
WEB_PASS = os.getenv("CENTINELA_PASS") or secrets.token_urlsafe(16)
VT_API_KEY = os.getenv("VT_API_KEY", "")
DB = os.getenv("CENTINELA_DB", "centinela.db")

CMDS, HOSTS, VT_CACHE = {}, {}, {}

def init_db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, host TEXT, type TEXT, ts TEXT, data TEXT, alert TEXT, mitre TEXT, severity INT)")
    c.execute("CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY, rtype TEXT, pat TEXT, desc TEXT, mitre TEXT, sev INT, kill INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS rtr (id INTEGER PRIMARY KEY, host TEXT, cmd TEXT, out TEXT, ts TEXT)")
    if c.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0:
        c.executemany("INSERT INTO rules (rtype, pat, desc, mitre, sev, kill) VALUES (?,?,?,?,?,?)", [
            ("proc_name", "nc", "Netcat Reverse Shell", "T1059.004 - Unix Shell", 75, 0),
            ("proc_name", "sleep", "Simulación de Amenaza (Sleep)", "T1059 - Command Execution", 30, 0),
            ("cmdline", "/dev/tcp/", "Bash TCP Reverse Shell", "T1059.004 - Unix Shell", 95, 1),
            ("cmdline", "/dev/shm/", "Ejecución Fileless en Memoria RAM (/dev/shm)", "T1620 - Reflective Code Loading", 90, 1),
            ("cmdline", "memfd:", "Ejecución Anónima en Memoria (memfd_create)", "T1620 - Reflective Code Loading", 95, 1),
            ("env", "ld_preload", "Secuestro de Librerías (LD_PRELOAD Hijacking)", "T1574.006 - Dynamic Linker Hijacking", 85, 1),
            ("path_prefix", "/tmp/", "Ejecución de binario desde carpeta temporal (/tmp)", "T1204 - User Execution", 60, 0)
        ])
    c.commit(); c.close()

init_db()

class Event(BaseModel):
    host_id: str; event_type: str; data: dict

class CmdReq(BaseModel):
    host_id: str; action: str; target: str = ""

class RuleReq(BaseModel):
    rule_type: str; pattern: str; description: str; mitre: str = "T1059"; severity: int = 50; auto_kill: bool = False

def check_web(
    req: Request,
    creds: HTTPBasicCredentials | None = Depends(security),
):
    from server.auth import (
        SESSION_COOKIE_NAME,
        verify_credentials,
        verify_session_token,
    )

    cookie_user = verify_session_token(req.cookies.get(SESSION_COOKIE_NAME))
    if cookie_user:
        return cookie_user

    if creds and verify_credentials(creds.username, creds.password):
        return creds.username

    accept = req.headers.get("accept", "")
    is_html_nav = req.method == "GET" and "text/html" in accept and not req.url.path.startswith("/api/")
    headers = {} if is_html_nav else {"WWW-Authenticate": "Basic"}
    raise HTTPException(status_code=401, headers=headers)

def check_token(h: str | None):
    if h != f"Bearer {TOKEN}": raise HTTPException(401)

def check_web_or_token(
    req: Request,
    authorization: str | None = Header(default=None),
    creds: HTTPBasicCredentials | None = Depends(security),
):
    if authorization and TOKEN and authorization == f"Bearer {TOKEN}":
        return "token"
    return check_web(req, creds)

def check_virustotal(sha256: str, host_id: str, pid: int, proc_name: str):
    if not VT_API_KEY or not sha256 or sha256 == "N/A" or sha256 in VT_CACHE:
        return
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": VT_API_KEY}, timeout=5)
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            VT_CACHE[sha256] = malicious
            if malicious >= 3:
                c = sqlite3.connect(DB)
                c.execute("INSERT INTO rules (rtype, pat, desc, mitre, sev, kill) VALUES (?,?,?,?,?,?)",
                          ("sha256", sha256, f"VirusTotal Malware ({malicious} motores): {proc_name}", "T1204.002 - Malicious File", 100, 1))
                c.commit(); c.close()
                if pid: CMDS.setdefault(host_id, []).append({"action": "kill", "target": str(pid)})
    except Exception:
        pass

@app.get("/", response_class=HTMLResponse)
def index(req: Request):
    from server.auth import SESSION_COOKIE_NAME, verify_session_token
    if not verify_session_token(req.cookies.get(SESSION_COOKIE_NAME)):
        return HTMLResponse(LOGIN_HTML)
    return templates.TemplateResponse(request=req, name="index.html")

@app.get("/health")
def health(user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    cnt = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    merged_hosts = dict(HOSTS)
    try:
        cnt += c.execute("SELECT COUNT(*) FROM telemetry_graph").fetchone()[0]
        for hid, ts in c.execute("SELECT host_id, ts FROM sensor_health").fetchall():
            merged_hosts.setdefault(hid, {"ip": "eBPF", "isolated": False, "risk_score": 0, "tamper": True})["last_seen"] = str(ts)
    except sqlite3.OperationalError:
        pass
    c.close()
    return {"events_count": cnt, "hosts": merged_hosts}

@app.post("/events")
def post_event(ev: Event, bg: BackgroundTasks, authorization: str | None = Header(default=None)):
    check_token(authorization)
    ts = datetime.now(timezone.utc).isoformat()
    h_info = HOSTS.setdefault(ev.host_id, {"ip": "N/A", "isolated": False, "risk_score": 0, "tamper": True})
    h_info["last_seen"] = ts
    if ev.data.get("host_ip"): h_info["ip"] = ev.data["host_ip"]

    alert, mitre, sev = "", "", 0
    c = sqlite3.connect(DB)

    if ev.event_type == "process":
        name = (ev.data.get("name") or "").lower()
        cmd = (ev.data.get("cmdline") or "").lower()
        sha = (ev.data.get("sha256") or "").lower()
        env = (ev.data.get("env") or "").lower()
        exe = (ev.data.get("exe") or "").lower()
        pid = ev.data.get("pid")

        for rt, pat, desc, m_tag, s_val, kill in c.execute("SELECT rtype, pat, desc, mitre, sev, kill FROM rules"):
            p = pat.lower()
            matched = (
                (rt == "proc_name" and name == p) or
                (rt == "cmdline" and p in cmd) or
                (rt == "sha256" and sha == p) or
                (rt == "env" and p in env) or
                (rt == "path_prefix" and exe.startswith(p))
            )
            if matched:
                alert = f"{desc} {'[AUTO-KILL]' if kill else ''}"
                mitre, sev = m_tag, s_val
                if kill and pid: CMDS.setdefault(ev.host_id, []).append({"action": "kill", "target": str(pid)})
                break

        if sha and sha != "N/A" and VT_API_KEY:
            bg.add_task(check_virustotal, sha, ev.host_id, pid, name)

    elif ev.event_type == "connection" and ev.data.get("remote_port") in {4444, 1337, 9001}:
        alert = f"Conexión C2 detectada: {ev.data.get('remote_ip')}:{ev.data.get('remote_port')}"
        mitre, sev = "T1071 - Application Layer Protocol", 85

    elif ev.event_type == "tamper_alert":
        alert = f"Intento de Sabotaje al Sensor: {ev.data.get('detail')}"
        mitre, sev = "T1562.001 - Impair Defenses", 100
    elif ev.event_type == "file_change":
        alert = f"Integridad comprometida: {ev.data.get('file')}"
        mitre, sev = "T1098 - Account Manipulation", 80

    elif ev.event_type == "rtr_output":
        c.execute("INSERT INTO rtr (host, cmd, out, ts) VALUES (?,?,?,?)", (ev.host_id, ev.data.get("command"), ev.data.get("output"), ts))

    if sev > 0:
        h_info["risk_score"] = min(100, h_info.get("risk_score", 0) + int(sev * 0.4))

    if ev.event_type not in {"heartbeat", "rtr_output"}:
        c.execute("INSERT INTO events (host, type, ts, data, alert, mitre, severity) VALUES (?,?,?,?,?,?,?)",
                  (ev.host_id, ev.event_type, ts, json.dumps(ev.data), alert, mitre, sev))
    c.commit(); c.close()
    return {"ok": True}

@app.post("/commands")
def add_cmd(req: CmdReq, user: str = Depends(check_web_or_token)):
    if req.action == "isolate" and req.host_id in HOSTS: HOSTS[req.host_id]["isolated"] = True
    elif req.action == "disable_tamper" and req.host_id in HOSTS:
        HOSTS[req.host_id]["tamper"] = False
    elif req.action == "enable_tamper" and req.host_id in HOSTS:
        HOSTS[req.host_id]["tamper"] = True
    elif req.action == "unisolate" and req.host_id in HOSTS:
        HOSTS[req.host_id]["isolated"] = False
        HOSTS[req.host_id]["risk_score"] = 0
    CMDS.setdefault(req.host_id, []).append({"action": req.action, "target": req.target})
    return {"ok": True}

@app.get("/commands/{host_id}")
def get_cmds(host_id: str, authorization: str | None = Header(default=None)):
    check_token(authorization)
    HOSTS.setdefault(host_id, {"risk_score": 0})["last_seen"] = datetime.now(timezone.utc).isoformat()
    return {"commands": CMDS.pop(host_id, [])}

@app.get("/alerts")
def alerts(user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    rows = c.execute("SELECT host, type, ts, data, alert, mitre, severity FROM events WHERE alert != '' ORDER BY id DESC LIMIT 40").fetchall()
    out = [{"host_id": r[0], "event_type": r[1], "timestamp": r[2], "data": json.loads(r[3]), "alert_msg": r[4], "mitre": r[5], "severity": r[6]} for r in rows]
    try:
        ioa_rows = c.execute("SELECT host_id, ts, technique, rule, severity, detail, process_guid FROM ioa_alerts ORDER BY id DESC LIMIT 40").fetchall()
        sev_map = {"LOW": 30, "MEDIUM": 55, "HIGH": 80, "CRITICAL": 100}
        for r in ioa_rows:
            out.append({
                "host_id": r[0],
                "event_type": "ioa_v7",
                "timestamp": str(r[1]),
                "data": {"process_guid": r[6], "detail": r[5]},
                "alert_msg": f"{r[3]}: {r[5]}",
                "mitre": r[2],
                "severity": sev_map.get(r[4], 70),
            })
    except sqlite3.OperationalError:
        pass
    c.close()
    return out[:40]

@app.get("/rules")
def get_rules(user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    rows = c.execute("SELECT id, rtype, pat, desc, mitre, sev, kill FROM rules ORDER BY id DESC").fetchall(); c.close()
    return [{"id": r[0], "rule_type": r[1], "pattern": r[2], "description": r[3], "mitre": r[4], "severity": r[5], "auto_kill": bool(r[6])} for r in rows]

@app.post("/rules")
def post_rule(r: RuleReq, user: str = Depends(check_web_or_token)):
    c = sqlite3.connect(DB)
    c.execute("INSERT INTO rules (rtype, pat, desc, mitre, sev, kill) VALUES (?,?,?,?,?,?)", (r.rule_type, r.pattern, r.description, r.mitre, r.severity, int(r.auto_kill)))
    c.commit(); c.close()
    return {"ok": True}

@app.delete("/rules/{rid}")
def del_rule(rid: int, user: str = Depends(check_web_or_token)):
    c = sqlite3.connect(DB); c.execute("DELETE FROM rules WHERE id=?", (rid,)); c.commit(); c.close()
    return {"ok": True}

@app.get("/rtr/{host_id}")
def get_rtr(host_id: str, user: str = Depends(check_web)):
    c = sqlite3.connect(DB)
    rows = c.execute("SELECT cmd, out, ts FROM rtr WHERE host=? ORDER BY id DESC LIMIT 15", (host_id,)).fetchall(); c.close()
    return [{"command": r[0], "output": r[1], "timestamp": r[2]} for r in rows]

from server.rtr.router import router as rtr_router
from server.modules.platform import router as platform_router
app.include_router(rtr_router)
app.include_router(platform_router)

from server.modules.enrollment import router as enroll_router
from server.modules.spotlight import router as spotlight_router
app.include_router(enroll_router)
app.include_router(spotlight_router)

@app.get("/graph", response_class=HTMLResponse)
def graph_view(req: Request):
    from fastapi.responses import RedirectResponse
    from server.auth import SESSION_COOKIE_NAME, verify_session_token
    if not verify_session_token(req.cookies.get(SESSION_COOKIE_NAME)):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request=req, name="graph.html")

from server.modules.identity_cloud import router as identity_router
app.include_router(identity_router)

from server.correlator.feedback import router as soc_feedback_router
app.include_router(soc_feedback_router)

from server.correlator.soc_ops import router as soc_ops_router
app.include_router(soc_ops_router)

from server.correlator.exclusions import router as exclusions_router
from server.modules.posture import router as posture_router
from server.rtr.evidence import router as evidence_router
app.include_router(exclusions_router)
app.include_router(posture_router)
app.include_router(evidence_router)

from server.ingest.custom_iocs import router as custom_iocs_router
from server.correlator.incidents import router as incidents_router
from server.ingest.stix_export import router as stix_router
from server.modules.dlp_scan import router as dlp_router
app.include_router(custom_iocs_router)
app.include_router(incidents_router)
app.include_router(stix_router)
app.include_router(dlp_router)

from server.ingest.search import router as search_router
from server.rtr.approvals import router as approvals_router
app.include_router(search_router)
app.include_router(approvals_router)

from server.modules.policies import router as policies_router
from server.modules.fim import router as fim_router
from server.correlator.scheduled_hunts import router as hunts_router
from server.modules.reporting import router as reporting_router
app.include_router(policies_router)
app.include_router(fim_router)
app.include_router(hunts_router)
app.include_router(reporting_router)

from server.pg_sync import router as pg_sync_router, start_background_sync
app.include_router(pg_sync_router)
start_background_sync()

LOGIN_HTML = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Centinela EDR — Acceso</title>
  <style>
    body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e5e7eb;font-family:system-ui,sans-serif}
    form{width:min(92vw,360px);padding:24px;border-radius:12px;background:#111827;border:1px solid #1f2937}
    h1{font-size:1.15rem;margin:0 0 16px}
    label{display:block;font-size:.85rem;margin:12px 0 4px;color:#9ca3af}
    input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #374151;background:#0f172a;color:#f9fafb;font-size:1rem}
    button{width:100%;margin-top:18px;padding:11px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:1rem;cursor:pointer}
  </style>
</head>
<body>
  <form id="login-form" method="post" action="/auth/login" autocomplete="off">
    <h1>Centinela EDR</h1>
    <div id="err" style="display:none;margin-bottom:12px;padding:8px 10px;border-radius:8px;background:#450a0a;color:#fecaca;font-size:.88rem"></div>
    <label for="u">Usuario</label>
    <input id="u" name="username" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" required>
    <label for="p">Contraseña</label>
    <input id="p" name="password" type="password" autocomplete="new-password" autocorrect="off" autocapitalize="none" spellcheck="false" required>
    <div style="display:flex;gap:8px;margin-top:14px">
  <button type="button" id="toggle-pw" style="margin-top:0;width:auto;padding:11px 12px;background:#374151">Ver</button>
  <button type="submit" style="margin-top:0;flex:1">Entrar</button>
</div>
  </form>
  <script>
    const tgl = document.getElementById("toggle-pw");
    if (tgl) {
      tgl.addEventListener("click", () => {
        const inp = document.getElementById("p");
        const show = inp.type === "password";
        inp.type = show ? "text" : "password";
        tgl.textContent = show ? "Ocultar" : "Ver";
      });
    }
    document.getElementById("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const err = document.getElementById("err");
      err.style.display = "none";
      const u = document.getElementById("u").value.trim();
      const p = document.getElementById("p").value.trim();
      const res = await fetch("/auth/login", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        credentials: "same-origin",
        body: JSON.stringify({username: u, password: p})
      });
      if (res.ok) {
        window.location.replace("/");
        return;
      }
      const data = await res.json().catch(() => ({}));
      err.textContent = data.detail || "Credenciales no válidas";
      err.style.display = "block";
    });
  </script>
</body>
</html>"""

@app.post("/auth/login")
async def auth_login(req: Request):
    from fastapi.responses import JSONResponse, RedirectResponse
    from server.auth import (
        SESSION_COOKIE_NAME,
        SESSION_TTL_SECONDS,
        create_session_token,
        verify_credentials,
    )

    content_type = req.headers.get("content-type", "")
    is_json = content_type.startswith("application/json")
    if is_json:
        body = await req.json()
        username = str(body.get("username", ""))
        password = str(body.get("password", ""))
    else:
        from urllib.parse import parse_qs
        raw_body = (await req.body()).decode("utf-8", errors="replace")
        parsed = parse_qs(raw_body, keep_blank_values=True)
        username = parsed.get("username", [""])[0]
        password = parsed.get("password", [""])[0]

    if not verify_credentials(username, password):
        import hashlib
        from server.auth import WEB_PASS
        h_in = hashlib.sha256(password.encode("utf-8")).hexdigest()[:8]
        h_ok = hashlib.sha256(WEB_PASS.encode("utf-8")).hexdigest()[:8]
        import hashlib
        from server.auth import WEB_PASS
        h_in = hashlib.sha256(password.encode("utf-8")).hexdigest()[:8]
        h_ok = hashlib.sha256(WEB_PASS.encode("utf-8")).hexdigest()[:8]
        print(f"[AUTH_FAIL] len_in={len(password)} len_ok={len(WEB_PASS)} h_in={h_in} h_ok={h_ok}")
        return JSONResponse({"detail": "Invalid credentials"}, status_code=401)

    token = create_session_token(username)
    is_https = req.url.scheme == "https" or req.headers.get("x-forwarded-proto") == "https"
    resp = JSONResponse({"ok": True, "user": username}) if is_json else RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=is_https,
        samesite="lax",
        path="/",
    )
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    return resp

@app.post("/auth/logout")
def auth_logout():
    from fastapi.responses import RedirectResponse
    from server.auth import SESSION_COOKIE_NAME
    resp = RedirectResponse(url="/", status_code=303)
    resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return resp

