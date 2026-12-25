#!/usr/bin/env python3
import hashlib
import json
import os
import subprocess
import urllib.request
from pathlib import Path

REPO = os.getenv("CENTINELA_GH_REPO", "jegarciaveliz8-sys/centinela-edr")
RELEASE_DIR = Path(os.getenv("CENTINELA_RELEASE_DIR", "/var/lib/centinela/releases"))
VERSION_FILE = RELEASE_DIR / "current_version"
APPLY_SCRIPT = Path(os.getenv("CENTINELA_APPLY_SCRIPT", "/home/jose/centinela_edr/deploy/apply_update.sh"))

def fetch_latest_release() -> dict:
    url = f"https://api.github.com/repos/{REPO}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "centinela-edr-updater",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))

def download_file(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "centinela-edr-updater"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        dest.write_bytes(resp.read())

def verify_sha256(target: Path, expected_hex: str) -> bool:
    actual = hashlib.sha256(target.read_bytes()).hexdigest().lower()
    return actual == expected_hex.strip().lower()

def main() -> int:
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    rel = fetch_latest_release()
    tag = rel.get("tag_name", "").strip()
    if not tag:
        print("Release sin tag_name")
        return 0

    current = VERSION_FILE.read_text(encoding="utf-8").strip() if VERSION_FILE.exists() else ""
    if current == tag:
        print(f"Sin cambios: ya en {tag}")
        return 0

    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    deb_names = [n for n in assets if n.endswith("_amd64.deb") and f"{n}.sha256" in assets]
    if deb_names:
        deb_name = deb_names[0]
        deb_path = RELEASE_DIR / deb_name
        sha_path = RELEASE_DIR / f"{deb_name}.sha256"
        download_file(assets[deb_name], deb_path)
        download_file(assets[f"{deb_name}.sha256"], sha_path)
        expected = sha_path.read_text(encoding="utf-8").split()[0]
        if not verify_sha256(deb_path, expected):
            deb_path.unlink(missing_ok=True)
            raise SystemExit(f"SHA-256 invalido para {deb_name}; descarga descartada")
        print(f"Verificado SHA-256 de {deb_name} ({tag})")

    pub = RELEASE_DIR / "pub.pem"
    cand = RELEASE_DIR / "centinela-sensor.new"
    sig = RELEASE_DIR / "centinela-sensor.sig"
    if pub.exists() and cand.exists() and sig.exists() and APPLY_SCRIPT.exists():
        subprocess.run([str(APPLY_SCRIPT), str(pub), str(cand), str(sig)], check=True)

    VERSION_FILE.write_text(tag + "\n", encoding="utf-8")
    print(f"Actualizado registro de version a {tag}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
