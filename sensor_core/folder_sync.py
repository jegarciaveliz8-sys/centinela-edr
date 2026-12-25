import subprocess

def apply_folder_rules(remote_rules: list[dict], applied_state: dict[str, str]) -> dict[str, str]:
    desired = {r["folder"]: r["mode"] for r in remote_rules}

    for folder in list(applied_state.keys()):
        if folder not in desired:
            subprocess.run(["./deploy/folder_policy.py", "del", folder], check=False)
            applied_state.pop(folder, None)

    for folder, mode in desired.items():
        if applied_state.get(folder) != mode:
            subprocess.run(["./deploy/folder_policy.py", "add", folder, mode], check=False)
            applied_state[folder] = mode

    return applied_state
