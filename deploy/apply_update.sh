#!/usr/bin/env bash
set -euo pipefail

PUBKEY="${1:?Uso: apply_update.sh <pubkey.pem> <nuevo_binario> <firma.sig> [destino]}"
CANDIDATE="${2:?Falta ruta del nuevo binario}"
SIGFILE="${3:?Falta ruta de la firma Ed25519}"
TARGET="${4:-/home/jose/centinela_edr/sensor_core/centinela-sensor}"
BACKUP="${TARGET}.prev"

openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin -in "$CANDIDATE" -sigfile "$SIGFILE"

if [[ -f "$TARGET" ]]; then
  cp -f "$TARGET" "$BACKUP"
fi

install -m 0755 "$CANDIDATE" "${TARGET}.new"
mv -f "${TARGET}.new" "$TARGET"

if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files centinela-agent.service >/dev/null 2>&1; then
  if ! systemctl restart centinela-agent.service || ! systemctl is-active --quiet centinela-agent.service; then
    if [[ -f "$BACKUP" ]]; then
      mv -f "$BACKUP" "$TARGET"
      systemctl restart centinela-agent.service || true
    fi
    echo "Fallo el arranque; rollback aplicado" >&2
    exit 1
  fi
fi

echo "Actualizacion verificada y aplicada en $TARGET"
