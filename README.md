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

## Operación en la nube, `systemd` y respaldos (`v7.3.0`)
- **Backend en Render (`render.yaml`):** API FastAPI en `https://centinela-edr-api.onrender.com` con sincronización automática de snapshots hacia PostgreSQL privado (`server/pg_sync.py`, `/api/ops/storage` y `/api/ops/storage/backup`).
- **Servicios persistentes (`deploy/systemd/`):** `centinela-agent.service` (sensor eBPF CO-RE/LSM + `forwarder.py`), `centinela-worker.service` (`agent_worker.py` con RTR y políticas dinámicas), `centinela-updater.timer` (releases verificados por SHA-256 y `Ed25519`) y `centinela-backup.timer` (respaldo diario local en `/var/backups/centinela/`).
- **Autoprotección y políticas en kernel (`sensor_core/bpf/`):** bloqueo dinámico por carpeta (`blocked_folders` en `folder_guard.bpf.h`) y protección de `agent.env` / binarios con ventana `maintenance_mode` (`tamper_files.bpf.h`).

## Operación en la nube, `systemd` y respaldos (`v7.3.0`)
- **Backend en Render (`render.yaml`):** API FastAPI en `https://centinela-edr-api.onrender.com` con sincronización automática de snapshots hacia PostgreSQL privado (`server/pg_sync.py`, `/api/ops/storage` y `/api/ops/storage/backup`).
- **Servicios persistentes (`deploy/systemd/`):** `centinela-agent.service` (sensor eBPF CO-RE/LSM + `forwarder.py`), `centinela-worker.service` (`agent_worker.py` con RTR y políticas dinámicas), `centinela-updater.timer` (releases verificados por SHA-256 y `Ed25519`) y `centinela-backup.timer` (respaldo diario local en `/var/backups/centinela/`).
- **Autoprotección y políticas en kernel (`sensor_core/bpf/`):** bloqueo dinámico por carpeta (`blocked_folders` en `folder_guard.bpf.h`) y protección de `agent.env` / binarios con ventana `maintenance_mode` (`tamper_files.bpf.h`).
