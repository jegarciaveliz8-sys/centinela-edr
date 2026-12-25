import subprocess

PROTECTED_ROOTS = ("/bin/", "/sbin/", "/usr/", "/etc/", "/lib/", "/lib64/", "/boot/", "/proc/", "/sys/")

def is_safe_folder(folder: str) -> bool:
    norm = folder.strip()
    if not norm.startswith("/") or norm == "/":
        return False
    if not norm.endswith("/"):
        norm += "/"
    if norm in PROTECTED_ROOTS:
        return False
    return not any(root.startswith(norm) for root in PROTECTED_ROOTS)

def apply_folder_rules(remote_rules: list[dict], applied_state: dict[str, str]) -> dict[str, str]:
    desired = {
        r["folder"]: r["mode"]
        for r in remote_rules
        if is_safe_folder(r.get("folder", "")) and r.get("mode") in ("detect", "prevent")
    }

    for folder in list(applied_state.keys()):
        if folder not in desired:
            subprocess.run(["./deploy/folder_policy.py", "del", folder], check=False)
            applied_state.pop(folder, None)

    for folder, mode in desired.items():
        if applied_state.get(folder) != mode:
            subprocess.run(["./deploy/folder_policy.py", "add", folder, mode], check=False)
            applied_state[folder] = mode

    return applied_state
