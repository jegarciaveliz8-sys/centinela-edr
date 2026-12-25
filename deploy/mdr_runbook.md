# Manual Operativo MDR 24/7 (Centinela EDR)

## Turnos y Escalamiento
- **Nivel 1 (Triaje 24/7):** Revisa alertas en `/api/ingest/alerts` e `/api/incidents`, marca `ack` en `/api/soc/ops/sla/{id}/ack` (< 15 min en `CRITICAL`) y etiqueta veredictos en `/api/soc/verdict`.
- **Nivel 2 (Respuesta):** Inspecciona linaje en `/graph`, ejecuta comandos permitidos en `/api/rtr/dispatch` y aplica cuarentena con `deploy/quarantine.sh` respetando `/api/soc/ops/roe`.
- **Nivel 3 (Caza e Ingeniería):** Ejecuta consultas en `/api/search/events` y `/api/hunts/{id}/run`, exporta evidencia con `/api/evidence/bundle/{host}/{guid}` y publica reglas probadas en `pytest`.
