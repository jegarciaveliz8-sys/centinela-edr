#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p pki /var/lib/centinela/spool

if [[ ! -f pki/ca.crt || ! -f pki/server.crt || ! -f pki/agent-01.crt ]]; then
  cat << 'EXT' > pki/server_ext.cnf
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:centinela-server,DNS:localhost,IP:127.0.0.1
EXT

  cat << 'EXT' > pki/client_ext.cnf
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EXT

  openssl genrsa -out pki/ca.key 4096
  openssl req -x509 -new -nodes -key pki/ca.key -sha256 -days 3650 \
    -subj "/CN=Centinela-Root-CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out pki/ca.crt

  openssl genrsa -out pki/server.key 2048
  openssl req -new -key pki/server.key -subj "/CN=centinela-server" -out pki/server.csr
  openssl x509 -req -in pki/server.csr -CA pki/ca.crt -CAkey pki/ca.key -CAcreateserial \
    -extfile pki/server_ext.cnf -out pki/server.crt -days 825 -sha256

  openssl genrsa -out pki/agent-01.key 2048
  openssl req -new -key pki/agent-01.key -subj "/CN=host-agent-01" -out pki/agent-01.csr
  openssl x509 -req -in pki/agent-01.csr -CA pki/ca.crt -CAkey pki/ca.key -CAcreateserial \
    -extfile pki/client_ext.cnf -out pki/agent-01.crt -days 365 -sha256
fi

export CENTINELA_USER="${CENTINELA_USER:-admin}"
export CENTINELA_PASS="${CENTINELA_PASS:-$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(16))')}"
export CENTINELA_TOKEN="${CENTINELA_TOKEN:-$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(24))')}"
export CENTINELA_SOAR_AUTO_QUARANTINE="${CENTINELA_SOAR_AUTO_QUARANTINE:-0}"
export CENTINELA_BASE_URL="${CENTINELA_BASE_URL:-https://centinela-server:8443}"
export CENTINELA_INGEST_URL="${CENTINELA_INGEST_URL:-https://centinela-server:8443/api/ingest}"
export CENTINELA_SERVER_IP="${CENTINELA_SERVER_IP:-127.0.0.1}"

pkill -f "uvicorn server.main:app" 2>/dev/null || true
sleep 1

./.venv/bin/uvicorn server.main:app --host 0.0.0.0 --port 8443 \
  --ssl-keyfile pki/server.key \
  --ssl-certfile pki/server.crt \
  --ssl-ca-certs pki/ca.crt \
  --ssl-cert-reqs 2 > /tmp/centinela_uvicorn.log 2>&1 &
UVICORN_PID=$!

PYTHONPATH=. ./.venv/bin/python sensor_core/agent_worker.py > /tmp/centinela_worker.log 2>&1 &
WORKER_PID=$!

trap 'kill "$UVICORN_PID" "$WORKER_PID" 2>/dev/null || true' EXIT INT TERM

echo "Consola : ${CENTINELA_BASE_URL}/graph (usuario: ${CENTINELA_USER} | clave: ${CENTINELA_PASS})"
sudo ./sensor_core/centinela-sensor | ./.venv/bin/python sensor_core/forwarder.py
