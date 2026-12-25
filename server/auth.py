import os
import secrets
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

security = HTTPBasic()
WEB_USER = os.getenv("CENTINELA_USER", "admin")
WEB_PASS = os.getenv("CENTINELA_PASS") or secrets.token_urlsafe(16)

def require_admin(creds: HTTPBasicCredentials = Depends(security)) -> str:
    ok_user = secrets.compare_digest(creds.username, WEB_USER)
    ok_pass = secrets.compare_digest(creds.password, WEB_PASS)
    if not (ok_user and ok_pass):
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Basic"})
    return creds.username
