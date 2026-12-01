# Scanner Evaluation — SENTINEL AI

Fecha: 2026-12-01. Investigación hecha en serie (memoria del host justa), no con agentes paralelos.
Estado de evidencia: **fuentes web de búsqueda; nada se ejecutó todavía**. Ningún escáner está probado en este host.

## Resumen

| Motor | Rol | Licencia | Docker | Salida | Decisión MVP |
|---|---|---|---|---|---|
| OWASP ZAP | DAST principal, crawl, auth | Apache 2.0 | `zaproxy/zap-stable` | JSON/HTML/XML/SARIF vía reporte | Sí (Fase 3) |
| Nuclei | Plantillas CVE/misconfig | MIT (ver nota) | `projectdiscovery/nuclei` | JSONL (`-jsonl`) | Sí (Fase 3) |
| Katana | Crawler | MIT (ver nota) | imagen oficial | JSONL | Opcional |
| httpx | Probing HTTP | MIT (ver nota) | imagen oficial | JSONL | Opcional |

Nota: la licencia de Nuclei, Katana y httpx es de conocimiento previo; la búsqueda solo confirmó
"Copyright ProjectDiscovery, Inc." en el LICENSE de Nuclei. **NOT VERIFIED**: leer cada LICENSE antes de distribuir.

## OWASP ZAP
- Licencia Apache 2.0; ya no es proyecto OWASP formal, lo mantiene su equipo con apoyo de Checkmarx ([qable](https://www.qable.io/knowledge-hub/tools/owasp-zap)).
- Línea 2.17 requiere Java 17+ ([trackr](https://www.trackr.live/scans/owasp-zap/)). Peso: JVM, estimado 1–2 GB RAM (**NOT VERIFIED** en este host).
- Automation Framework: plan YAML declarativo (spider, passive, active, reporte); viene en la imagen stable ([docs ZAP](https://www.zaproxy.org/docs/automate/automation-framework/)).
- Imagen oficial: [zaproxy/zap-stable](https://hub.docker.com/r/zaproxy/zap-stable).
- Autenticación: contextos con login por formulario, script, header/token. Detalle por validar en Fase 4.
- Integración: API REST de ZAP en red interna de escáner, con API key; nunca publicada.
- Riesgo: add-ons y releases semanales cambian; fijar versión de imagen por digest.

## Nuclei
- Escáner por plantillas YAML; repo de plantillas con más de 13 000 ([resumen](https://github.com/TerminalSkills/skills/blob/main/skills/nuclei-scanner/SKILL.md)).
- Imagen: [projectdiscovery/nuclei](https://hub.docker.com/r/projectdiscovery/nuclei). Repo: [GitHub](https://github.com/projectdiscovery/nuclei).
- Salida JSONL: fácil de normalizar.
- Modo seguro: excluir plantillas `intrusive`/`dos`, limitar rate (`-rl`) y concurrencia.
- Riesgo: plantillas de terceros son código de detección; fijar versión de plantillas y revisar.

## Katana y httpx
Opcionales. No se agregan al MVP (regla: sin sobreingeniería). ZAP ya hace crawl.
**NOT VERIFIED**: estado de mantenimiento actual; revisar al activarlos.

## Integración
- Un adaptador por motor (`ScannerEngine`): `prepare`, `run`, `collect`, `normalize`, `cancel`.
- Normalización a `finding` propio; guardar salida cruda como evidencia.
- Worker BullMQ ejecuta; red `scanner-net` aislada; sin socket Docker; límites de CPU/RAM.
- Validación de alcance (SSRF, DNS, redirects) ocurre en la API **antes** de encolar y en el worker antes de ejecutar.

## Recomendación
ZAP + Nuclei para Fase 3. Probar primero contra un objetivo local de laboratorio propio (contenedor), nunca contra sitios externos.
Complejidad: ZAP media-alta (auth, JVM), Nuclei baja.

## Pendiente de verificar
- Versiones exactas actuales, digests de imagen.
- Consumo real de RAM de ZAP en este host.
- Soporte de proxy/CA corporativa (Netskope) dentro de los contenedores.

Content was rephrased for compliance with licensing restrictions.
