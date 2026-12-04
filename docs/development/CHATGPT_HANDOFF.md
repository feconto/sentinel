# SENTINEL AI — Entrega para ChatGPT

Fecha: 2026-12-04. Resume lo hecho hasta ahora y pide el siguiente paso concreto.
Pégalo completo en ChatGPT junto con tu pregunta.

## Qué es SENTINEL AI
Plataforma defensiva de seguridad web, propia, local (Docker en Windows). Escanea solo
objetivos autorizados por el usuario. Backend NestJS, frontend Next.js, todo en Docker.
Meta: igualar a Acunetix/Burp Suite combinando un motor propio con motores de terceros
de código abierto, cada uno detrás de la misma interfaz `ScannerEngine`.

Repo: [github.com/feconto/sentinel](https://github.com/feconto/sentinel), rama
`feature/multi-engine-scanners` (todavía sin PR a `main`).

## Qué funciona hoy (verificado con comandos reales contra DVWA, no solo pruebas unitarias)

| Motor | Estado | Evidencia real |
|---|---|---|
| SENTINEL web-audit (propio) | Funciona de punta a punta | 18 hallazgos reales contra DVWA agresivo |
| **Nuclei** | Funciona de punta a punta | 2585 plantillas cargadas, 1 hallazgo real (WAF Detection) |
| **Dalfox** (XSS) | Funciona de punta a punta, con sesión autenticada | 1 hallazgo XSS reflejado real, tipo V, CWE-79, High, contra `vulnerabilities/xss_r/` |
| **sqlmap** (SQLi) | Funciona de punta a punta, con sesión autenticada | 4 técnicas reales confirmadas en `id` (boolean-blind, error-based, time-based, UNION) |
| **ZAP** (DAST general) | Adaptador + Dockerfile completos, imagen construye. **JVM no arrancó todavía** | `zap-baseline.py` llega a intentar iniciar ZAP; falla con "Failed to start ZAP" por memoria del host (0.5 GB libres al momento de la prueba) |

Los 4 primeros motores corren en secuencia desde `scans.service.ts`. ZAP está
registrado (visible en `engineStatus()`) pero **deliberadamente no conectado** al
loop de ejecución todavía.

## El problema actual (sin resolver): ZAP nunca terminó un scan real

Todo el código de ZAP está escrito y la imagen Docker construye con el binario
adentro, pero **nadie vio a ZAP completar un scan de punta a punta.** Se corrigieron
3 bugs reales encontrados en el camino (ver abajo), y en el último intento el script
llegó a arrancar la JVM, pero esta falló. La máquina tenía 0.5 GB libres en ese
momento; no se puede distinguir todavía si 0.5 GB simplemente no alcanza, o si hay
un cuarto bug que la falta de memoria está tapando.

### Los 3 bugs de ZAP ya arreglados (no los repitas)
1. `ModuleNotFoundError: yaml` — faltaban `pyyaml`/`requests` en la imagen final.
   Se agregó `pip3 install` (con la CA corporativa instalada antes, mismo patrón
   que ya usa `git clone` para sqlmap).
2. `ModuleNotFoundError: zapv2` — el paquete pip real se llama `zaproxy`, NO
   `python-owasp-zap-v2.4` (confirmado con `pip list` contra la imagen oficial).
3. `directory '/zap/wrk' is not mounted` — leyendo el código real de
   `zap-baseline.py`: toda ruta de archivo (`-J`, `-r`, etc.) se junta con un
   directorio de trabajo fijo usando `os.path.join` de Python, que descarta la
   ruta absoluta que pasábamos. Se creó `/zap/wrk` en el Dockerfile y se corrigió
   `zap.engine.ts` para pasar solo el nombre de archivo, no una ruta absoluta.

### Archivos clave
- `c:\project_local\sentinel\apps\api\src\modules\scanner-engines\zap.engine.ts` (+ `.spec.ts`, 4/4 PASS)
- `c:\project_local\sentinel\apps\api\src\modules\scans\scans.service.ts` (ZAP inyectado, NO en el loop)
- `c:\project_local\sentinel\deploy\api.Dockerfile` (etapa `zap`, copia `/zap` + instala OpenJDK 17 + pip deps)
- `c:\project_local\sentinel\deploy\lab\dvwa-standalone.compose.yaml` (lab DVWA aislado, para probar sin levantar todo el stack)

### Cómo quedó el Dockerfile para ZAP
```
FROM ghcr.io/zaproxy/zaproxy:stable AS zap
...
COPY --from=zap /zap /opt/zap
RUN apt-get install -y openjdk-17-jre-headless python3-pip ...
  && pip3 install pyyaml==6.0.4 requests==2.34.2 zaproxy==0.6.0
  && ln -s /opt/zap/zap-baseline.py /usr/local/bin/zap-baseline.py
  && mkdir -p /zap/wrk && chmod 1777 /zap/wrk
```

### Detalles que ChatGPT debe saber antes de sugerir algo
- Ningún motor de terceros confirma hallazgos: todos entran `needs_verification`.
- ScopeGuard valida el objetivo ANTES de invocar cualquier binario.
- sqlmap corre siempre con `--batch --risk 1`, nunca `--os-shell`/`--dump`.
- Ningún motor usa callbacks externos (Nuclei: `-no-interactsh`; Dalfox: sin
  `-b`/`--blind-oob`; ZAP: sin opción de callback activada).
- `zap-baseline.py` (low/medium) solo spidea + pasivo, sin ataques. `zap-full-scan.py`
  (high/aggressive) SÍ ataca de verdad, igual de espíritu que `sqlmap --risk 2+`.
- Host con poca RAM: durante esta sesión osciló entre 0.2 y 3.8 GB libres. ZAP (JVM)
  es, con mucho, el motor más pesado de los 5.

## Lo que se necesita de ti (ChatGPT)

Dame el siguiente paso concreto para terminar la verificación de ZAP de punta a
punta, y qué hacer con el resto de la Master Engineering Directive (httpx, Katana,
ffuf, testssl.sh, WPScan, orquestación paralela con BullMQ) que sigue sin empezar.
Pistas:

1. ¿Cuánta memoria mínima necesita realmente la JVM de ZAP para un `zap-baseline.py`
   contra un objetivo chico como DVWA? ¿Hay alguna flag para acotar el heap
   (`-Xmx`) vía `-z "-config ..."` y bajar ese mínimo?
2. Con los 3 bugs de dependencias ya resueltos, ¿qué log exacto pedirías ver primero
   la próxima vez que falle ("Failed to start ZAP" es genérico — hay un log de ZAP
   mismo en algún lado dentro del contenedor)?
3. Dado que Nuclei/Dalfox/sqlmap ya funcionan en vivo y ZAP está a medio camino,
   ¿conviene seguir con ZAP hasta cerrarlo, o pausarlo y avanzar con el resto de la
   directiva (httpx, orquestación BullMQ) mientras se libera memoria para volver a
   intentar ZAP?
4. La rama `feature/multi-engine-scanners` nunca se mergeó a `main` ni tiene PR
   abierto. ¿Alguna razón para abrir el PR ahora (con ZAP a medias) en vez de
   esperar a cerrar ZAP primero?

Responde con pasos concretos y en orden. No hace falta explicar teoría de seguridad web.
