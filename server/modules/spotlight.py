import json
import urllib.request
from fastapi import APIRouter

router = APIRouter(prefix="/api/spotlight", tags=["spotlight"])

@router.get("/scan/{package}/{version}")
def scan_package_cve(package: str, version: str, ecosystem: str = "Debian") -> dict:
    payload = json.dumps({
        "version": version,
        "package": {"name": package, "ecosystem": ecosystem},
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {"package": package, "version": version, "vulns": [], "error": str(exc)}

    vulns = [
        {"id": v.get("id"), "summary": v.get("summary", "")}
        for v in data.get("vulns", [])
    ]
    return {"package": package, "version": version, "count": len(vulns), "vulns": vulns}
