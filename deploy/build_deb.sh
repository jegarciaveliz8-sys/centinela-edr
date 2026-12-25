#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-7.2.0}"
OUT="centinela-edr_${VERSION}_amd64.deb"

rm -rf build dist pkg centinela-agent-daemon.spec
./.venv/bin/pyinstaller --onefile --paths . --name centinela-agent-daemon sensor_core/agent_worker.py

mkdir -p pkg/DEBIAN pkg/usr/sbin pkg/etc/centinela pkg/lib/systemd/system
cp sensor_core/centinela-sensor dist/centinela-agent-daemon pkg/usr/sbin/
chmod 0755 pkg/usr/sbin/centinela-sensor pkg/usr/sbin/centinela-agent-daemon
chmod 0644 deploy/systemd/centinela-*.service deploy/systemd/centinela-*.timer
cp deploy/systemd/centinela-*.service deploy/systemd/centinela-*.timer pkg/lib/systemd/system/

cat << CTRL > pkg/DEBIAN/control
Package: centinela-edr
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Centinela EDR
Description: Sensor eBPF CO-RE, BPF LSM y demonio de respuesta Centinela EDR
CTRL

dpkg-deb --root-owner-group --build pkg "${OUT}"
sha256sum "${OUT}" > "${OUT}.sha256"
rm -rf build dist pkg centinela-agent-daemon.spec
echo "Generado: ${OUT} y ${OUT}.sha256"
