# Security Architecture

Estado: DISEÑO. Ningún control está implementado ni probado todavía.

## Límites de confianza
```mermaid
flowchart LR
  B[Navegador] -->|TLS, JWT| API
  API -->|ScopeGuard| Q[Cola]
  Q --> W[Worker]
  W -->|scanner-net interna| S[ZAP / Nuclei]
  S -->|solo objetivo autorizado| T[Objetivo]
  W -->|datos sin secretos| AI[IA externa]
```
No confiable: frontend, objetivos escaneados, salida de escáneres, logs, archivos subidos, respuestas de la IA.

## ScopeGuard (obligatorio antes y durante cada escaneo)
1. Proyecto `active` y asset registrado.
2. Esquema http/https; puerto permitido.
3. Host coincide con `authorized_scopes`.
4. Resolver DNS en el backend; **todas** las IP resueltas deben ser públicas, salvo política de laboratorio explícita.
5. Bloqueo: loopback, 10/8, 172.16/12, 192.168/16, 169.254/16 (metadatos cloud), ::1, fc00::/7, fe80::/10.
6. Redirecciones: revalidar cada salto (máx. 5). Fijar la IP validada para evitar DNS rebinding.
7. Rutas excluidas respetadas. Repetir en el worker y en reglas de ZAP/Nuclei (incluir/excluir por contexto).
Tests obligatorios: IP privada, metadatos, redirección a interno, rebinding, IPv6, URL con credenciales, esquema file/gopher.

## Autenticación y autorización
- Contraseñas: argon2id. JWT de acceso corto (15 min) + refresh rotativo con revocación.
- Roles: `admin`, `analyst`, `viewer`. RBAC por endpoint; pertenencia a organización en cada consulta.
- Rate limiting en login y en endpoints de ingestión.

## Secretos
- Credenciales de objetivos: AES-256-GCM, clave en variable de entorno, `key_version`.
- Redacción en logs (`password`, `token`, `authorization`, `cookie`).
- Nunca en prompts de IA, reportes ni salidas de escáner (se redactan al guardar evidencia).

## Escáneres
- Red `scanner-net` interna, sin acceso a la BD ni al socket Docker.
- API de ZAP solo con clave y solo desde el worker.
- Límites: CPU, RAM, tiempo máximo, tasa de peticiones. Solo chequeos seguros; sin DoS ni payloads destructivos.
- Plantillas de Nuclei: versión fijada, excluir etiquetas `dos` e `intrusive`.

## Autenticación de escaneos
Validar sesión antes y durante (patrón de "logged-in/out"). Si se pierde, marcar `auth_coverage = lost` y no afirmar cobertura autenticada.

## IA y prompt injection
- Entradas delimitadas y marcadas como datos; sin instrucciones del contenido.
- Sin herramientas: la IA no ejecuta comandos, no cambia políticas, no hace peticiones.
- Salida con esquema; se descarta si cita IDs inexistentes.
- La IA no confirma hallazgos.

## Docker
No root, filesystem de solo lectura donde sea posible, `cap_drop: ALL`, `no-new-privileges`, sin puertos de escáner publicados.

## Auditoría
`audit_logs` append-only: login, cambios de alcance, creación de escaneos, cambios de estado de hallazgos, acceso a credenciales.

## Riesgos conocidos
| Riesgo | Mitigación | Estado |
|---|---|---|
| SSRF vía asset/redirect | ScopeGuard + rebinding pin | diseño |
| Fuga de credenciales | cifrado + redacción | diseño |
| Prompt injection desde hallazgos/logs | datos delimitados, sin herramientas | diseño |
| Plantillas Nuclei maliciosas | versión fijada, revisión | diseño |
| Falsa cobertura autenticada | validación continua de sesión | diseño |
| RAM del host insuficiente para ZAP | perfiles opcionales, límites | observado (0.1–3.4 GB libres) |
