# Database Design — PostgreSQL

Estado: DISEÑO. Sin migraciones aplicadas.
Convenciones: `id uuid` PK, `created_at`, `updated_at`, `deleted_at` (borrado lógico en entidades de usuario), snake_case.

```mermaid
erDiagram
  organizations ||--o{ users : has
  organizations ||--o{ projects : owns
  projects ||--o{ project_assets : has
  projects ||--o{ authorized_scopes : defines
  projects ||--o{ authentication_profiles : has
  projects ||--o{ scans : has
  scan_profiles ||--o{ scans : used_by
  project_assets ||--o{ scans : target
  scans ||--o{ scan_engine_executions : runs
  scans ||--o{ findings : produces
  findings ||--o{ finding_evidence : has
  findings }o--|| finding_fingerprints : identified_by
  scans ||--o{ scan_comparisons : base_or_target
  projects ||--o{ log_sources : has
  log_sources ||--o{ log_ingestions : receives
  log_ingestions ||--o{ security_events : yields
  incidents ||--o{ incident_events : groups
  security_events ||--o{ incident_events : in
  findings ||--o{ ai_investigations : analyzed_by
  projects ||--o{ reports : has
  users ||--o{ audit_logs : acts
```

## Tablas principales
| Tabla | Campos clave | Restricciones |
|---|---|---|
| users | email, password_hash (argon2id), role, organization_id | UNIQUE(email) |
| organizations | name | |
| projects | name, environment, status, owner_id, org_id, excluded_paths jsonb | UNIQUE(org_id, name) |
| project_assets | project_id, base_url, host, kind | UNIQUE(project_id, base_url) |
| authorized_scopes | project_id, host_pattern, allow_private bool, lab_policy | idx(project_id) |
| scan_profiles | key (passive/standard/authenticated/api/full), config jsonb | UNIQUE(key) |
| authentication_profiles | project_id, type, secret_ciphertext bytea, secret_nonce, key_version, validation jsonb | secreto nunca en claro |
| scans | project_id, asset_id, profile_id, status, started_at, finished_at, auth_coverage jsonb, scanner_versions jsonb | idx(project_id, started_at desc) |
| scan_engine_executions | scan_id, engine, version, status, raw_output_ref, error | idx(scan_id) |
| finding_fingerprints | hash, asset_id, first_seen_scan_id | UNIQUE(asset_id, hash) |
| findings | scan_id, fingerprint_id, title, severity, cvss, cwe, owasp, endpoint, parameter, status | idx(fingerprint_id), idx(scan_id, severity) |
| finding_evidence | finding_id, kind, content_ref, redacted bool | |
| scan_comparisons | base_scan_id, target_scan_id, summary jsonb | UNIQUE(base,target) |
| log_sources / log_ingestions | format, uploaded_by, size, status | |
| security_events | ingestion_id, ts, ip inet, method, path, status, category, raw_ref | idx(ts), idx(ip, ts) |
| incidents / incident_events | severity, status, window | |
| ai_investigations | finding_id/incident_id, provider, model, input_hash, output jsonb, tokens, cost | |
| reports | project_id, scan_id, format, ref | |
| audit_logs | actor_id, action, entity, entity_id, ip, at | append-only |

## Reglas
- Credenciales: AES-256-GCM, `key_version` permite rotar. Nunca en jsonb en claro ni en logs.
- Evidencia grande (salida cruda) en disco/volumen; BD guarda referencia y hash.
- Retención: crudos 90 días (configurable); hallazgos y auditoría sin caducidad por defecto.
- Migraciones: Prisma Migrate, una por cambio, probadas arriba y abajo en BD descartable.
- Seed de desarrollo: 1 organización, 1 admin, 1 proyecto de laboratorio. Contraseña por variable de entorno, no fija.

## NOT VERIFIED
Tipos exactos y rendimiento de índices: se validan en la Fase 2 con migración real.
