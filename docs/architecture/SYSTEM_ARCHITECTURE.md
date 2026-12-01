# System Architecture — SENTINEL AI

Estado: DISEÑO. Nada de esto está implementado todavía.

## 1. Componentes

```mermaid
flowchart LR
  U[Usuario] --> WEB[sentinel-web<br/>Next.js]
  WEB -->|REST /api/v1| API[sentinel-api<br/>NestJS]
  API --> PG[(PostgreSQL)]
  API --> RD[(Redis)]
  API -->|encola| Q[BullMQ]
  Q --> WK[sentinel-worker]
  WK --> PG
  WK -->|API interna| ZAP[sentinel-zap]
  WK -->|ejecuta| NUC[sentinel-nuclei]
  WK -->|AIProvider| AI[(IA externa configurable)]
  SCH[sentinel-scheduler] --> Q
```

Monorepo: `apps/api`, `apps/web`, `deploy/`, `docs/`. Un solo backend (monolito modular) más un proceso worker con el mismo código.

## 2. Módulos del backend
auth, users, organizations, projects, assets (alcance autorizado), scan-profiles, authentication-profiles, scans, scanner-engines (adaptadores), findings, evidence, scan-comparison, logs, events, incidents, reports, ai, notifications, audit, system.
Regla: infraestructura (Prisma, BullMQ, HTTP a escáneres) detrás de interfaces; la lógica de dominio no importa SDKs.

## 3. Flujo de un escaneo
1. `POST /projects/:id/scans` con `assetId` y `profile`.
2. API: RBAC → proyecto activo → asset registrado → **ScopeGuard** (ver SECURITY_ARCHITECTURE) → crea `scan(status=queued)` → encola.
3. Worker: revalida alcance → crea `scan_engine_execution` por motor → ejecuta adaptador (límites de tiempo y tasa).
4. Adaptador devuelve salida cruda → se guarda como evidencia → `normalize()` → hallazgos.
5. Fingerprint por hallazgo → upsert → estado `detected` / `reopened`.
6. Scan pasa a `completed` o `failed` (con motivo). Cobertura autenticada se registra aparte.

## 4. Interfaces clave
```ts
interface ScannerEngine {
  readonly id: string;
  prepare(ctx: ScanContext): Promise<void>;
  run(ctx: ScanContext, signal: AbortSignal): Promise<RawResult>;
  normalize(raw: RawResult): NormalizedFinding[];
  cancel(executionId: string): Promise<void>;
}
interface AIProvider {
  generate(req): Promise<AIText>;
  generateStructured<T>(req, schema): Promise<T>;
  analyzeFinding(f: FindingView): Promise<Analysis>;
  investigateIncident(i: IncidentView): Promise<Analysis>;
  recommendRemediation(f: FindingView): Promise<Remediation>;
}
```

## 5. Fingerprint de hallazgos
`sha256(engineRuleId normalizado | assetId | método | ruta normalizada | parámetro | clase CWE)`. Dos hallazgos con el mismo título pero distinto endpoint o parámetro **no** se unen.

## 6. Comparación de escaneos
Entrada: dos scans del mismo asset. Salida: new, fixed, persistent, reopened, severity_changed, endpoints añadidos/quitados, cambio de cobertura. Se calcula por conjuntos de fingerprints.

## 7. Estados de hallazgo
detected → needs_verification → confirmed | false_positive | accepted_risk → fixed → reopened.
`confirmed` exige evidencia técnica y un usuario o verificación auditada; la IA no puede fijarlo.

## 8. Logs
Subida por archivo o `POST /logs/ingest` → parser por formato → `security_events` normalizados → reglas de detección → incidentes (correlación por IP + ventana de tiempo). Sin bloqueo automático de IP.

## 9. Contratos de API (v1)
| Ruta | Métodos |
|---|---|
| /api/v1/auth/login, /refresh | POST |
| /api/v1/projects | GET, POST |
| /api/v1/projects/:id | GET, PATCH, DELETE (lógico) |
| /api/v1/projects/:id/assets | GET, POST |
| /api/v1/projects/:id/scans | GET, POST |
| /api/v1/scans/:id, /findings, /compare | GET |
| /api/v1/findings, /findings/:id | GET, PATCH (estado) |
| /api/v1/authentication-profiles | GET, POST |
| /api/v1/logs/ingest, /logs/events | POST, GET |
| /api/v1/incidents | GET |
| /api/v1/reports | GET, POST |
| /api/v1/ai/investigations | POST, GET |
| /health, /health/ready | GET |

Listas paginadas (`page`, `pageSize` ≤ 100). Errores: `{ code, message, details? }`. OpenAPI en `/api/docs`.

## 10. IA
`AIProvider` con adaptadores `external-openai-compatible` (primero), luego `ollama`, `vllm`. Clave solo en backend. Entrada a prompts: datos estructurados sin secretos, delimitados como no confiables. Salida validada con esquema; debe citar IDs de hallazgo y evidencia. Sin herramientas de shell ni red para la IA.

## 11. Puntaje de seguridad
Metodología a documentar en `docs/security/SCORING.md` antes de mostrarlo. Hasta entonces el dashboard muestra solo conteos.

## 12. Decisiones abiertas (ADR pendientes)
- ADR-001 Prisma vs alternativa.
- ADR-002 Auth: JWT corto + refresh rotativo.
- ADR-003 Cifrado de credenciales: AES-256-GCM con clave en variable de entorno (KMS futuro).
- ADR-004 Ejecución de Nuclei: contenedor efímero vs servicio persistente (sin docker.sock → persistente con wrapper HTTP interno).
