# Centinela EDR

Prototipo funcional de plataforma **Endpoint Detection & Response (EDR)** inspirada en CrowdStrike Falcon, desarrollada en Python (FastAPI) y Linux.

## Capacidades Principales
- **Telemetría en Tiempo Real:** Monitoreo de procesos (`PID`, `PPID`, árbol de ejecución, línea de comandos y hash `SHA256`), conexiones de red y cambios en archivos críticos (`/etc/passwd`, `/etc/hosts`).
- **Prevención Activa (NGAV) y Reglas IOA:** Motor dinámico de reglas en SQLite con capacidad de terminación automática (`Auto-Kill`) por nombre de proceso, patrón de comando o hash `SHA256`.
- **Contención de Red:** Aislamiento remoto de hosts infectados (`Network Containment`) y bloqueo de IPs maliciosas mediante `iptables`.
- **Real-Time Response (RTR):** Consola forense remota integrada en la interfaz web.
- **Despliegue Rápido y Seguridad:** Comunicación cifrada por HTTPS, autenticación básica en consola web e instalador automático vía `systemd`.
