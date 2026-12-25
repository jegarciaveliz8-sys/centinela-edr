#!/usr/bin/env python3
import subprocess
import sys

if len(sys.argv) < 3:
    raise SystemExit("Uso: folder_policy.py <add|del> /ruta/carpeta/ [detect|prevent]")

action = sys.argv[1]
folder = sys.argv[2]
if not folder.endswith("/"):
    folder += "/"
raw = folder.encode("utf-8")
if len(raw) >= 64:
    raise SystemExit("Ruta demasiado larga (maximo 63 bytes)")

key_hex = [f"0x{b:02x}" for b in raw.ljust(64, b"\x00")]
if action == "add":
    mode = "0x01" if (len(sys.argv) > 3 and sys.argv[3] == "detect") else "0x02"
    cmd = ["sudo", "bpftool", "map", "update", "name", "blocked_folders", "key", "hex", *key_hex, "value", "hex", mode]
elif action == "del":
    cmd = ["sudo", "bpftool", "map", "delete", "name", "blocked_folders", "key", "hex", *key_hex]
else:
    raise SystemExit("Accion invalida: usa add o del")

subprocess.run(cmd, check=True)
print(f"OK ({action}): {folder}")
