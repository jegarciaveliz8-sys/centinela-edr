# Centinela EDR v7.0 (Enterprise Kernel & Threat Intel Architecture)

Plataforma completa de Endpoint Detection & Response (EDR) y Next-Gen Antivirus (NGAV) inspirada en CrowdStrike Falcon, desarrollada en Python, C (eBPF) y FastAPI.

## Arquitectura y Capacidades
- **Telemetria en el Kernel (eBPF / BCC):** Hook directo en `sys_enter_execve` para capturar ejecuciones efimeras, arboles de procesos (`PPID -> PID`), hashes `SHA256` y variables de entorno (`LD_PRELOAD`).
- **Deteccion Fileless y Memoria:** Identificacion de codigo cargado en RAM (`/dev/shm`, `memfd_create`) y secuestro de librerias dinamicas.
- **Mapeo MITRE ATT&CK y Risk Score:** Clasificacion automatica por Tactica/Tecnica y calculo dinamico de riesgo por host (0-100).
- **Threat Intelligence:** Integracion asincrona con la API de VirusTotal para reputacion de hashes en tiempo real.
- **Prevencion Activa (Auto-Kill) y Contencion:** Bloqueo inmediato de procesos maliciosos, aislamiento de red (`Network Containment`) y bloqueo de IPs via `iptables`.
- **Real-Time Response (RTR):** Consola forense interactiva desde el navegador web.
- **Tamper Protection:** Autoproteccion del sensor mediante inmutabilidad de archivos a nivel de sistema (`chattr +i`) controlada desde la consola SOC.

## Despliegue Rapido
1. Iniciar Servidor Central (HTTPS + Autenticacion):
   `uvicorn server.main:app --host 0.0.0.0 --port 8443 --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem`

2. Desplegar Sensor en cualquier endpoint Linux en 1 comando:
   `curl -sk https://<IP_SERVIDOR>:8443/install.sh | sudo bash`
