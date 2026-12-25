import os
import stat
from fastapi import APIRouter, Depends
from server.auth import require_admin

router = APIRouter(prefix="/api/posture", tags=["posture"])

def evaluate_sshd_config(lines: list[str]) -> list[dict]:
    findings: list[dict] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("permitrootlogin") and low.split()[-1] in {"yes", "without-password"}:
            findings.append({"check": "SSH_ROOT_LOGIN", "severity": "HIGH", "line": line})
        if low.startswith("passwordauthentication") and low.split()[-1] == "yes":
            findings.append({"check": "SSH_PASSWORD_AUTH", "severity": "MEDIUM", "line": line})
    return findings

@router.get("/local")
def check_local_posture(_admin: str = Depends(require_admin)) -> dict:
    findings: list[dict] = []
    sshd_path = "/etc/ssh/sshd_config"
    if os.path.exists(sshd_path):
        try:
            with open(sshd_path, "r", encoding="utf-8", errors="ignore") as fh:
                findings.extend(evaluate_sshd_config(fh.readlines()))
        except OSError:
            pass
    for sensitive in ("/etc/shadow", "/etc/crontab"):
        if os.path.exists(sensitive):
            mode = stat.S_IMODE(os.stat(sensitive).st_mode)
            if mode & 0o002:
                findings.append({"check": "WORLD_WRITABLE", "severity": "CRITICAL", "path": sensitive})
    return {"count": len(findings), "findings": findings}
