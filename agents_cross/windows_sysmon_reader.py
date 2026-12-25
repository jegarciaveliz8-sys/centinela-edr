import json
import os
import re
import socket
import ssl
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as ET
from agents_cross.windows_etw_adapter import normalize_etw_event

HOST_ID = socket.gethostname()
INGEST_URL = os.getenv("CENTINELA_INGEST_URL", "https://centinela-server:8443/api/ingest")
CA_FILE = os.getenv("CENTINELA_CA_FILE", "")
CERT_FILE = os.getenv("CENTINELA_CERT_FILE", "")
KEY_FILE = os.getenv("CENTINELA_KEY_FILE", "")
SHA256_RE = re.compile(r"SHA256=([0-9A-Fa-f]{64})")

def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=CA_FILE or None)
    if CERT_FILE and KEY_FILE:
        ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    return ctx

def parse_sysmon_xml(xml_text: str, host_id: str = HOST_ID) -> list[dict]:
    wrapped = f"<Events>{xml_text}</Events>"
    root = ET.fromstring(wrapped)
    normalized: list[dict] = []

    for ev_node in root.findall(".//{*}Event"):
        sys_node = ev_node.find("{*}System")
        eid_node = sys_node.find("{*}EventID") if sys_node is not None else None
        if eid_node is None or eid_node.text not in {"1", "3"}:
            continue

        fields: dict[str, str] = {}
        for d in ev_node.findall(".//{*}EventData/{*}Data"):
            name = d.attrib.get("Name")
            if name and d.text:
                fields[name] = d.text

        hashes = fields.get("Hashes", "")
        m_sha = SHA256_RE.search(hashes)
        raw = {
            "ProcessId": fields.get("ProcessId", 0),
            "ParentProcessId": fields.get("ParentProcessId", 0),
            "ImageFileName": fields.get("Image", ""),
            "DestinationIp": fields.get("DestinationIp", "0.0.0.0"),
            "DestinationPort": fields.get("DestinationPort", 0),
            "SHA256": m_sha.group(1) if m_sha else "",
        }
        item = normalize_etw_event(host_id, raw)
        item["kind"] = 1 if eid_node.text == "1" else 2
        normalized.append(item)
    return normalized

def read_sysmon_batch(max_events: int = 50) -> list[dict]:
    cmd = [
        "wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational",
        "/q:*[System[(EventID=1 or EventID=3)]]",
        f"/c:{max_events}", "/rd:true", "/f:xml",
    ]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=8)
    return parse_sysmon_xml(out, HOST_ID)

def send_events(events: list[dict]) -> None:
    if not events:
        return
    body = json.dumps({"host_id": HOST_ID, "events": events}).encode("utf-8")
    req = urllib.request.Request(
        INGEST_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, context=_ssl_context(), timeout=5):
        pass

if __name__ == "__main__":
    while True:
        try:
            send_events(read_sysmon_batch())
        except Exception:
            pass
        time.sleep(5)
