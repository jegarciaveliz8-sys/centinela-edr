import os
import secrets
import sqlite3
import subprocess
import time
from fastapi import APIRouter, Depends, HTTPException
from server.auth import require_admin
from pydantic import BaseModel

DB = os.getenv("CENTINELA_DB", "centinela.db")
PKI_DIR = os.getenv("CENTINELA_PKI_DIR", "pki")
router = APIRouter(prefix="/api/enroll", tags=["enrollment"])

def init_enrollment() -> None:
    with sqlite3.connect(DB) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS enroll_tokens (
                token TEXT PRIMARY KEY,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS enrolled_hosts (
                host_id TEXT PRIMARY KEY,
                revoked INTEGER NOT NULL DEFAULT 0,
                enrolled_at REAL NOT NULL
            )
        """)

init_enrollment()

class EnrollRequest(BaseModel):
    token: str
    host_id: str
    csr_pem: str

@router.post("/token")
def create_one_time_token(ttl_minutes: int = 15, _admin: str = Depends(require_admin)) -> dict:
    tok = secrets.token_urlsafe(24)
    exp = time.time() + (ttl_minutes * 60)
    with sqlite3.connect(DB) as c:
        c.execute("INSERT INTO enroll_tokens (token, expires_at, used) VALUES (?,?,0)", (tok, exp))
    return {"token": tok, "expires_at": exp}

@router.post("/sign")
def sign_agent_csr(req: EnrollRequest) -> dict:
    now = time.time()
    with sqlite3.connect(DB) as c:
        row = c.execute(
            "SELECT expires_at, used FROM enroll_tokens WHERE token=?",
            (req.token,),
        ).fetchone()
        if not row or row[1] == 1 or now > row[0]:
            raise HTTPException(status_code=403, detail="Token invalido, usado o expirado")
        c.execute("UPDATE enroll_tokens SET used=1 WHERE token=?", (req.token,))
        c.execute(
            "INSERT OR REPLACE INTO enrolled_hosts (host_id, revoked, enrolled_at) VALUES (?,0,?)",
            (req.host_id, now),
        )

    csr_path = os.path.join(PKI_DIR, f"{req.host_id}.csr")
    crt_path = os.path.join(PKI_DIR, f"{req.host_id}.crt")
    with open(csr_path, "w", encoding="utf-8") as fh:
        fh.write(req.csr_pem)

    subprocess.run(
        [
            "openssl", "x509", "-req",
            "-in", csr_path,
            "-CA", os.path.join(PKI_DIR, "ca.crt"),
            "-CAkey", os.path.join(PKI_DIR, "ca.key"),
            "-CAcreateserial",
            "-out", crt_path,
            "-days", "365",
            "-sha256",
        ],
        check=True,
        timeout=10,
    )
    with open(crt_path, "r", encoding="utf-8") as fh:
        cert_pem = fh.read()
    return {"host_id": req.host_id, "certificate_pem": cert_pem}

@router.post("/revoke/{host_id}")
def revoke_host(host_id: str, _admin: str = Depends(require_admin)) -> dict:
    with sqlite3.connect(DB) as c:
        c.execute("UPDATE enrolled_hosts SET revoked=1 WHERE host_id=?", (host_id,))
    return {"host_id": host_id, "revoked": True}
