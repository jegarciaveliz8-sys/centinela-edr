# Centinela EDR v7.0 (eBPF CO-RE, BPF LSM & Threat Intel)

![Centinela CI](https://github.com/jegarciaveliz8-sys/centinela-edr/actions/workflows/ci.yml/badge.svg)

Plataforma modular de Endpoint Detection & Response (EDR) para Linux construida en C (eBPF CO-RE / `libbpf`), Python y FastAPI.

## Arquitectura y Capacidades
- **Sensor nativo eBPF CO-RE (`sensor_core/`):** Telemetría en `BPF_MAP_TYPE_RINGBUF` con `cgroup_id` para `execve`, `execveat`, `tcp_v4_connect`, `tcp_v6_connect`, DNS (`udp_sendmsg`), `ptrace`, `memfd_create`, `mprotect (PROT_EXEC)`, `commit_creds` e `init_module`/`finit_module`.
- **Prevención síncrona y Tamper Guard (BPF LSM):** Bloqueo en kernel (`-EPERM`) sobre ejecuciones en `/dev/shm/` y `memfd:`, escritura en `/etc/ld.so.preload` y señales `SIGKILL`/`SIGTERM` contra el PID del sensor.
- **Transporte mTLS y Enrollment (`server/modules/enrollment.py`):** CA raíz propia (`--ssl-cert-reqs 2`), cola offline en disco (`/var/lib/centinela/spool`) e inscripción con tokens de un solo uso.
- **Threat Graph, IOAs y Threat Intel (`server/ingest/`, `server/correlator/`):** Correlación en ventana de 120 s (incluyendo `T1505.003`), linaje por `process_guid`, caché persistente de VirusTotal v3 (24 h), firmas YARA (`rules/centinela.yar`) y playbooks SOAR.
- **RTR, Cuarentena y Plataforma (`server/rtr/`, `server/modules/`, `deploy/`):** Lista blanca de comandos con bitácora SQLite, aislamiento con tabla dedicada `nftables` (`deploy/quarantine.sh`), escaneo de paquetes vía OSV (`spotlight.py`) y política de anillos (`deploy/release_rings.json`).

## Inicio rápido
```bash
./deploy/start_lab.sh
```
