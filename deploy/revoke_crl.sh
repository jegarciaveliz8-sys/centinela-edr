#!/usr/bin/env bash
set -euo pipefail

CERT_TO_REVOKE="${1:?Uso: revoke_crl.sh <ruta_cert_agente.crt>}"
PKI_DIR="${CENTINELA_PKI_DIR:-pki}"

mkdir -p "$PKI_DIR/crl_db"
touch "$PKI_DIR/crl_db/index.txt"
[[ -f "$PKI_DIR/crl_db/crlnumber" ]] || echo "1000" > "$PKI_DIR/crl_db/crlnumber"

cat << 'CNF' > "$PKI_DIR/crl_openssl.cnf"
[ ca ]
default_ca = centinela_ca

[ centinela_ca ]
database = pki/crl_db/index.txt
crlnumber = pki/crl_db/crlnumber
default_md = sha256
default_crl_days = 30
CNF

openssl ca -config "$PKI_DIR/crl_openssl.cnf" \
  -keyfile "$PKI_DIR/ca.key" -cert "$PKI_DIR/ca.crt" \
  -revoke "$CERT_TO_REVOKE"

openssl ca -config "$PKI_DIR/crl_openssl.cnf" \
  -keyfile "$PKI_DIR/ca.key" -cert "$PKI_DIR/ca.crt" \
  -gencrl -out "$PKI_DIR/ca.crl"

if command -v nginx >/dev/null 2>&1 && pgrep -x nginx >/dev/null 2>&1; then
  nginx -s reload
fi
echo "CRL actualizada en $PKI_DIR/ca.crl"
