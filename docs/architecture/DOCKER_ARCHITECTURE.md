# Docker Architecture

Estado: DISEÑO. Compose aún no probado.

```mermaid
flowchart TB
  subgraph app-net
    web[sentinel-web] --> api[sentinel-api]
    api --> pg[(postgres)]
    api --> rd[(redis)]
    worker[sentinel-worker] --> pg
    worker --> rd
    sched[sentinel-scheduler] --> rd
  end
  subgraph scanner-net [scanner-net interna]
    worker --> zap[sentinel-zap]
    worker --> nuc[sentinel-nuclei]
  end
```
El worker es el único servicio en ambas redes. `scanner-net` es `internal: true` salvo la salida hacia el objetivo por un proxy de salida con reglas de alcance (a definir en Fase 3).

## Servicios
| Servicio | Perfil | Imagen | Límite RAM inicial | Puerto host |
|---|---|---|---|---|
| sentinel-postgres | core | postgres:16-alpine | 512 MB | ninguno |
| sentinel-redis | core | redis:7-alpine | 128 MB | ninguno |
| sentinel-api | core | build apps/api | 512 MB | 127.0.0.1:4000 |
| sentinel-worker | core | build apps/api | 512 MB | ninguno |
| sentinel-scheduler | core | build apps/api | 128 MB | ninguno |
| sentinel-web | core | build apps/web | 512 MB | 127.0.0.1:3000 |
| sentinel-zap | scanners | zaproxy/zap-stable (digest fijado) | 1.5 GB | ninguno |
| sentinel-nuclei | scanners | projectdiscovery/nuclei (versión fijada) | 512 MB | ninguno |
| lab-target | lab | app vulnerable propia/local | 256 MB | ninguno |

Los puertos publicados escuchan solo en 127.0.0.1. Los límites son estimaciones: **NOT VERIFIED**.

## Reglas
- `docker compose --profile core up` por defecto; `scanners` y `lab` bajo demanda (host con poca RAM).
- Healthchecks en todos; `depends_on: condition: service_healthy`.
- `user:` no root, `read_only: true` + tmpfs donde sea posible, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`.
- Volúmenes con nombre: `pgdata`, `evidence`, `zap-sessions`.
- Secretos: `.env` local (ignorado por git), `.env.example` con marcadores.
- Logs JSON a stdout, rotación `json-file` (10 MB × 3).
- Parada limpia: `stop_grace_period: 30s`, manejo de SIGTERM en la API y el worker.
- Proxy TLS corporativo (Netskope): CA opcional montada solo si existe.
- Copia de seguridad: `pg_dump` programado al volumen `backups` (Fase 8).
