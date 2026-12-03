# SENTINEL AI — Entrega para ChatGPT

Fecha: 2026-12-03. Resume lo hecho hasta ahora y pide el siguiente paso concreto.
Pégalo completo en ChatGPT junto con tu pregunta.

## Qué es SENTINEL AI
Plataforma defensiva de seguridad web, propia, local (Docker en Windows). Escanea solo
objetivos autorizados por el usuario. Backend NestJS, frontend Next.js, todo en Docker.
Meta: igualar a Acunetix/Burp Suite combinando un motor propio con motores de terceros
de código abierto, cada uno detrás de la misma interfaz `ScannerEngine`.

## Qué funciona hoy (probado con comandos reales)

| Parte | Estado |
|---|---|
| Proyectos, alcance (scope), activos | Funciona. Bloquea IP privadas, metadatos de nube, redirecciones fuera de alcance |
| Motor propio (SENTINEL web-audit): pasivo, rastreo, login genérico, XSS/SQLi/redirect/cmdi/SSTI | Funciona de punta a punta. Scan real contra DVWA agresivo: 18 hallazgos reales confirmados |
| **Nuclei** (motor de terceros, miles de plantillas) | Código y pruebas unitarias listas (3/3 PASS). Binario copiado en el Dockerfile. **Sin build de imagen ni scan real todavía** |
| **Dalfox** (motor de terceros, especialista XSS) | Código y pruebas unitarias listas (3/3 PASS). Binario copiado en el Dockerfile. **Sin build ni scan real todavía** |
| **sqlmap** (motor de terceros, especialista SQLi) | Código y pruebas unitarias listas (3/3 PASS). Script Python + wrapper copiado en el Dockerfile. **Sin build ni scan real todavía** |
| Orquestación de los 4 motores en `scans.service.ts` | Hecho: corren en secuencia (propio → Nuclei → Dalfox → sqlmap). Un motor de terceros que falla no tumba el scan |
| Regla de estado de hallazgos | Hecho: todo hallazgo de un motor de terceros entra como `needs_verification`, nunca `detected`/`confirmed` a secas |
| Suite dirigida `scanner-engines` (43 pruebas) | PASS 43/43, con `tsc --noEmit` limpio |

## El problema actual (sin resolver)

**La imagen Docker con los 3 motores de terceros nunca se construyó.** Todo el código de
Nuclei, Dalfox y sqlmap está escrito, probado con pruebas unitarias (binarios simulados,
sin red real) y conectado al orquestador, pero **nadie corrió `docker build` con ellos
adentro, y por lo tanto nadie corrió un scan real contra DVWA usando los binarios de
verdad.** Todo lo reportado como "funciona" para estos 3 motores es a nivel de unidad,
no de integración.

### Por qué no se construyó
Docker Desktop estuvo apagado la mayor parte de esta sesión (decisión explícita del
usuario, para no competir por memoria con otro trabajo en la misma máquina, que tenía
entre 1.0 y 3.2 GB libres la mayor parte del tiempo). Cuando se intentó el build con
Docker ya apagado, el comando falló al conectar al motor de Docker (`dockerDesktopLinuxEngine`
pipe no encontrado), no por falta de memoria.

### Archivos clave de los motores de terceros
- `c:\project_local\sentinel\apps\api\src\modules\scanner-engines\nuclei.engine.ts` (+ `.spec.ts`)
- `c:\project_local\sentinel\apps\api\src\modules\scanner-engines\dalfox.engine.ts` (+ `.spec.ts`)
- `c:\project_local\sentinel\apps\api\src\modules\scanner-engines\sqlmap.engine.ts` (+ `.spec.ts`)
- `c:\project_local\sentinel\apps\api\src\modules\scans\scans.service.ts` (orquestación de los 4 motores)
- `c:\project_local\sentinel\deploy\api.Dockerfile` (copia los 3 binarios/scripts a la imagen)

### Cómo quedó cada binario en el Dockerfile
- Nuclei: binario Go oficial, copiado de `projectdiscovery/nuclei:latest` a `/usr/local/bin/nuclei`.
- Dalfox: binario Go oficial, copiado de `hahwul/dalfox:latest` (ruta real `/app/dalfox`, verificada
  con `docker run`) a `/usr/local/bin/dalfox`.
- sqlmap: no tiene binario compilado. Se clona el repo oficial (`python:3.12-slim` + `git clone
  --depth 1`) a `/opt/sqlmap`, y un wrapper de shell en `/usr/local/bin/sqlmap` lo invoca con
  `python3`. Se agrega `python3` a la imagen final de Node.

### Detalles que ChatGPT debe saber antes de sugerir algo
- Ningún motor de terceros confirma hallazgos: todos entran `needs_verification` por regla
  del proyecto, sin importar si el motor mismo los marca como "vulnerable confirmado"
  (p. ej. Dalfox tipo `V`).
- ScopeGuard valida el objetivo ANTES de invocar cualquier binario (Nuclei, Dalfox, sqlmap):
  ningún motor de terceros elige su propio objetivo ni puede saltarse el alcance.
- sqlmap corre siempre con `--batch --risk 1`, nunca `--os-shell`, `--dump` ni opciones de
  explotación real.
- Ningún motor de terceros usa interactsh/callbacks externos (Nuclei: `-no-interactsh`;
  Dalfox: `--skip-bav`): nada debe salir de la red del propio escáner.

## Lo que se necesita de ti (ChatGPT)

Dame el orden concreto para terminar la integración de los 3 motores de terceros, de
punta a punta, no solo a nivel de código. Pistas:

1. ¿Construir primero con solo Nuclei verificado en vivo, y agregar Dalfox/sqlmap de uno
   en uno, o construir los 3 juntos y depurar lo que falle?
2. ¿Algo del Dockerfile se ve frágil para ti? (p. ej. la ruta `/app/dalfox` dentro de la
   imagen oficial, o clonar el repo completo de sqlmap en vez de un release fijo)
3. Una vez con la imagen construida, ¿qué comando de scan real contra DVWA correrías
   primero para confirmar que cada motor de terceros sí ejecuta su binario real (no solo
   que el código compila)?
4. ¿Falta algo de memoria/CPU en el `compose.yaml` para que 4 motores corriendo en
   secuencia (uno de ellos Python) no se vuelvan lentos o inestables en una máquina con
   poca RAM?

Responde con pasos concretos y en orden. No hace falta explicar teoría de seguridad web.
