# SENTINEL AI — Matriz de evaluación de motores

Fecha: 2026-12-03. Pedida por la Master Engineering Directive, sección 4 y 14, antes de
integrar cualquier herramienta nueva. Cubre todas las herramientas listadas en la
directiva (grupos A-H) más las ya integradas.

Columnas: Mantenimiento = ¿sigue activo hoy?. Salida = ¿tiene JSON/machine-readable?.
Docker = ¿imagen oficial lista?. Peso = RAM/CPU aproximado al correr.

## Grupo A — DAST general

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Estado en SENTINEL |
|---|---|---|---|---|---|---|
| OWASP ZAP | Apache-2.0 | Activo | JSON, HTML, XML | Sí (`zaproxy/zap-stable`) | Alto (JVM, 1-2 GB) | No integrado. Prioridad crítica según la directiva |
| Nuclei | MIT | Activo | JSONL | Sí (`projectdiscovery/nuclei`) | Bajo (Go) | Integrado. Código + 3 pruebas unitarias PASS. **Build de imagen y scan real: no verificados** |
| SENTINEL Web Audit | Propio | Activo (este proyecto) | Propio | N/A (corre en el mismo proceso API) | Bajo | Integrado y verificado en vivo: 18 hallazgos reales contra DVWA |

## Grupo B — Inyección especializada

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Estado en SENTINEL |
|---|---|---|---|---|---|---|
| Dalfox | MIT | Activo | JSON/JSONL | Sí (`hahwul/dalfox`) | Bajo (Go) | Integrado. Código + 3 pruebas unitarias PASS. **Build e2e: no verificado** |
| sqlmap | GPL-2.0 | Activo | Texto (sin JSON nativo) | No oficial; se clona el repo | Medio (Python) | Integrado. Código + 3 pruebas unitarias PASS. **Build e2e: no verificado** |
| Commix | GPL-3.0 | Bajo (últimos commits espaciados) | Texto | No oficial | Medio (Python) | No evaluado a fondo. Pendiente |
| XSStrike | GPL-3.0 | Bajo mantenimiento, varios issues abiertos sin responder | Texto | No oficial | Bajo (Python) | Riesgo: Dalfox ya cubre XSS con mejor mantenimiento y JSON nativo. No agregar sin evidencia de cobertura adicional |

## Grupo C — Reconocimiento y fingerprinting

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Nota |
|---|---|---|---|---|---|---|
| httpx | MIT | Activo | JSON | Sí (`projectdiscovery/httpx`) | Muy bajo (Go) | Candidato fuerte para Fase de reconocimiento, mismo proveedor que Nuclei |
| Katana | MIT | Activo | JSON | Sí (`projectdiscovery/katana`) | Bajo (Go) | Candidato para descubrimiento, puede reemplazar parte del crawler propio en sitios grandes |
| WhatWeb | GPL-2.0 | Activo (lento) | JSON | No oficial mantenido | Bajo (Ruby) | Útil para fingerprint de CMS antes de decidir si correr WPScan |
| WAFW00F | BSD-3 | Activo | JSON | No oficial mantenido | Bajo (Python) | Útil para saber si hay WAF antes de correr motores agresivos |
| Subfinder | MIT | Activo | JSON | Sí (`projectdiscovery/subfinder`) | Bajo (Go) | **Riesgo de alcance**: todo subdominio que descubra debe re-validar ScopeGuard antes de escanearse, nunca auto-autorizar |

## Grupo D — Descubrimiento de directorios

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Nota |
|---|---|---|---|---|---|---|
| ffuf | MIT | Activo | JSON | Sí (`ffuf/ffuf`) | Bajo (Go) | Recomendado: mismo lenguaje/estilo que Nuclei/httpx/Katana, fácil de operar |
| Feroxbuster | MIT | Activo | JSON | Sí (`epi052/feroxbuster`) | Bajo (Rust) | Alternativa válida, recursión nativa; redundante con ffuf si solo se usa uno |
| Dirsearch | GPL-2.0 | Activo | JSON | No oficial mantenido | Bajo (Python) | No agregar junto con ffuf: misma categoría, sin ventaja clara |

**Recomendación:** un solo motor de este grupo por defecto. ffuf, por binario Go liviano
y salida JSON nativa, igual que el resto del stack ProjectDiscovery ya usado.

## Grupo E — Descubrimiento de parámetros HTTP

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Nota |
|---|---|---|---|---|---|---|
| Arjun | MIT | Activo | JSON | No oficial mantenido | Bajo (Python) | Único candidato serio en esta categoría; alimentaría parámetros a Dalfox/sqlmap |

## Grupo F — Servidor web y TLS

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Nota |
|---|---|---|---|---|---|---|
| Nikto | GPL-2.0 | Activo, lento | XML/CSV, sin JSON nativo | No oficial mantenido | Bajo (Perl) | Salida difícil de parsear de forma confiable; postergado en la sesión anterior por este motivo |
| testssl.sh | GPLv2 | Activo | JSON | No oficial mantenido, pero es un script bash portable | Muy bajo | Recomendado como motor TLS principal: salida JSON real, sin dependencias pesadas |
| SSLyze | AGPL-3.0 | Activo | JSON | Sí (`nablac0d3/sslyze`) | Bajo (Python) | Alternativa/validador secundario a testssl.sh; licencia AGPL a revisar con el usuario antes de distribuir |

**Recomendación:** testssl.sh como motor principal de TLS; SSLyze opcional, no ambos por defecto.

## Grupo G — CMS

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Nota |
|---|---|---|---|---|---|---|
| WPScan | GPL-3.0 (con cláusula de uso de base de datos de vulnerabilidades) | Activo | JSON | Sí (`wpscanteam/wpscan`) | Medio (Ruby) | Requiere API token gratuito de WPScan para la base de datos de vulnerabilidades; correr solo si WhatWeb detecta WordPress |

Joomla/Drupal: sin herramienta dedicada evaluada aquí; cobertura parcial ya vía
plantillas de Nuclei (`nuclei-templates` incluye detección de CMS).

## Grupo H — Seguridad de APIs

| Herramienta | Licencia | Mantenimiento | Salida | Docker oficial | Peso | Nota |
|---|---|---|---|---|---|---|
| Schemathesis | MIT | Activo | JSON, JUnit | Sí (`schemathesis/schemathesis`) | Medio (Python) | Solo aplica cuando el usuario provee OpenAPI/GraphQL; no debe ser parte del perfil de escaneo normal |

## Resumen de la recomendación de selección final

| Fase | Motores recomendados | Motivo |
|---|---|---|
| Reconocimiento | httpx, WhatWeb, WAFW00F | Livianos, informan decisiones de los siguientes motores |
| Descubrimiento | Katana, ffuf, Arjun | Un motor por categoría, sin duplicar cobertura |
| Vulnerabilidades | SENTINEL, Nuclei, ZAP, Dalfox, sqlmap | ZAP es el único DAST general nuevo; los otros 4 ya existen |
| TLS/servidor | testssl.sh | Único con JSON nativo confiable en este grupo |
| CMS | WPScan (condicional) | Solo si se detecta WordPress |
| API | Schemathesis (condicional) | Solo si hay spec OpenAPI/GraphQL |

**No se recomienda** integrar: Commix, XSStrike, Dirsearch, Feroxbuster, SSLyze de forma
simultánea a sus equivalentes — misma categoría, sin cobertura adicional demostrada
(regla de la directiva, sección 4: "Do not integrate overlapping engines without
demonstrating additional detection coverage").

## Pendiente de verificación (no asumido, no reportado como funcionando)

- Nuclei, Dalfox, sqlmap: código y pruebas unitarias listas, **build de imagen Docker y
  scan real end-to-end NO verificados todavía** (Docker Desktop estuvo apagado toda la
  sesión anterior por ahorro de memoria).
- Ninguna herramienta del Grupo C en adelante tiene código escrito todavía: esta tabla es
  solo la evaluación pedida antes de empezar a implementar (sección 4 y ACTION 4/5).
