import re
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from server.auth import require_admin

router = APIRouter(prefix="/api/dlp", tags=["dlp"])

SECRET_PATTERNS = {
    "PRIVATE_KEY_HEADER": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GITHUB_TOKEN": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "BEARER_JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b"),
}

class TextScanReq(BaseModel):
    content: str

@router.post("/scan-text")
def scan_text_secrets(req: TextScanReq, _admin: str = Depends(require_admin)) -> dict:
    hits: list[dict] = []
    for idx, line in enumerate(req.content.splitlines(), start=1):
        for label, regex in SECRET_PATTERNS.items():
            if regex.search(line):
                hits.append({"line": idx, "secret_type": label})
    return {"count": len(hits), "findings": hits}
