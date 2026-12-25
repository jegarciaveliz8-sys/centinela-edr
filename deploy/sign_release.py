#!/usr/bin/env python3
import subprocess
import sys

def main() -> None:
    if len(sys.argv) < 4:
        raise SystemExit("Uso: sign_release.py <sign|verify> <llave.pem> <archivo> [firma.sig]")
    mode, key_path, target = sys.argv[1], sys.argv[2], sys.argv[3]
    sig_path = sys.argv[4] if len(sys.argv) > 4 else f"{target}.sig"

    if mode == "sign":
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", key_path, "-rawin", "-in", target, "-out", sig_path],
            check=True,
        )
        print(f"Firmado: {sig_path}")
    elif mode == "verify":
        subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key_path, "-rawin", "-in", target, "-sigfile", sig_path],
            check=True,
        )
        print(f"Firma Ed25519 valida: {target}")
    else:
        raise SystemExit("Modo invalido: usa sign o verify")

if __name__ == "__main__":
    main()
