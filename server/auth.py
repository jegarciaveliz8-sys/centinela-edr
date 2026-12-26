import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Optional

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials

security = HTTPBasic(auto_error=False)

WEB_USER = os.getenv("CENTINELA_USER", "admin")
WEB_PASS = os.getenv("CENTINELA_PASS") or secrets.token_urlsafe(16)
SESSION_COOKIE_NAME = "centinela_session"
SESSION_TTL_SECONDS = int(os.getenv("CENTINELA_SESSION_TTL", "86400"))

_SESSION_SECRET_RAW = os.getenv("CENTINELA_SESSION_SECRET")
if _SESSION_SECRET_RAW:
    SESSION_SECRET = _SESSION_SECRET_RAW.encode("utf-8")
else:
    SESSION_SECRET = hashlib.sha256(f"centinela-session:{WEB_PASS}".encode("utf-8")).digest()


def verify_credentials(username: str, password: str) -> bool:
    return secrets.compare_digest(username, WEB_USER) and secrets.compare_digest(password, WEB_PASS)


def create_session_token(username: str, ttl_seconds: int = SESSION_TTL_SECONDS) -> str:
    payload = {
        "sub": username,
        "exp": int(time.time()) + ttl_seconds,
        "nonce": secrets.token_urlsafe(8),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(SESSION_SECRET, payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{payload_b64}.{sig_b64}"


def verify_session_token(token: Optional[str]) -> Optional[str]:
    if not token or "." not in token:
        return None
    payload_b64, sig_b64 = token.split(".", 1)
    expected_sig = hmac.new(SESSION_SECRET, payload_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        padded_sig = sig_b64 + "=" * (-len(sig_b64) % 4)
        given_sig = base64.urlsafe_b64decode(padded_sig.encode("ascii"))
    except Exception:
        return None
    if not hmac.compare_digest(expected_sig, given_sig):
        return None
    try:
        padded_payload = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded_payload.encode("ascii")))
    except Exception:
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    sub = payload.get("sub")
    if not isinstance(sub, str) or not secrets.compare_digest(sub, WEB_USER):
        return None
    return sub


def require_admin(
    request: Request,
    creds: Optional[HTTPBasicCredentials] = Depends(security),
) -> str:
    cookie_user = verify_session_token(request.cookies.get(SESSION_COOKIE_NAME))
    if cookie_user:
        return cookie_user

    if creds and verify_credentials(creds.username, creds.password):
        return creds.username

    is_browser = (
        "sec-fetch-mode" in request.headers
        or "text/html" in request.headers.get("accept", "")
        or bool(request.cookies)
    )
    has_basic_header = request.headers.get("authorization", "").lower().startswith("basic ")
    headers = {"WWW-Authenticate": "Basic"} if (has_basic_header or not is_browser) else {}
    raise HTTPException(status_code=401, headers=headers)
