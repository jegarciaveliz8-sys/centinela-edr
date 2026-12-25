import re
from fastapi import Header

CN_RE = re.compile(r"CN=([^,/]+)")

def resolve_tenant(x_centinela_client_dn: str | None = Header(default=None)) -> str:
    if not x_centinela_client_dn:
        return "default"
    match = CN_RE.search(x_centinela_client_dn)
    if not match:
        return "default"
    cn = match.group(1).strip()
    if ":" in cn:
        return cn.split(":", 1)[0]
    return "default"
