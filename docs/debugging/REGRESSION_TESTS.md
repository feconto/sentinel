# Regression Tests

Estado: 120 de 120 pruebas automaticas en verde, corridas dentro de Docker
(`docker run --rm sentinel-api:dev npx jest`). Las 117 anteriores a este trabajo se
preservaron sin cambios de comportamiento; se agregaron 3 nuevas para los bugs
encontrados en esta investigacion.

## Pruebas nuevas de esta investigacion

| Prueba | Archivo | Que cubre |
|---|---|---|
| "never visits a logout link found while crawling" | `passive.spec.ts` | El crawler nunca agrega ni visita una URL de logout, ni desde un enlace de la pagina de inicio ni en profundidad. |
| "keeps the submit button name/value in probeTargets params but marks it as skipFields" | `passive.spec.ts` | El boton submit de un formulario se manda siempre con su valor real, pero nunca aparece como parametro atacable. |
| "detects SQLi on a form that only runs its query when the submit button name/value is present" | `web-audit.spec.ts` | Reproduce el comportamiento real de DVWA (la consulta solo corre con `Submit=Submit`) y confirma que el motor completo detecta el error SQL en ese caso. |

## Pruebas de la iteracion anterior (ya existentes, relacionadas)
- "strips a bare '#' form action, never leaving a fragment in the probe URL"
- "createClient strips URL fragments" (defensa general en el cliente HTTP)
- "reads a fresh token from formUrl, posts it, and keeps the cookie the server sets
  for the rest of the scan" (cookie del ajuste de seguridad)
- "never breaks the scan if the setup step fails"

## Integracion end-to-end contra el laboratorio DVWA real
No se uso un simulador para la verificacion final: se ejecuto el escaneo agresivo
completo, de punta a punta (frontend -> API -> motor -> DVWA real en Docker), via
`labs/dvwa/scan-with-login.ps1 -Level aggressive`. Resultado real, citado tal cual:

```
aggressive -> completed
login: attempted=True ok=True username=admin reason=
hallazgos=18 peticiones=594 paginas=36
critical:cmdi.echo-based http://host.docker.internal:4280/vulnerabilities/cryptography/index.php
critical:cmdi.echo-based http://host.docker.internal:4280/vulnerabilities/exec/
critical:cmdi.echo-based http://host.docker.internal:4280/vulnerabilities/fi/
high:sqli.error-based http://host.docker.internal:4280/vulnerabilities/brute/
high:sqli.error-based http://host.docker.internal:4280/vulnerabilities/sqli/
high:xss.reflected http://host.docker.internal:4280/vulnerabilities/csp/
high:xss.reflected http://host.docker.internal:4280/vulnerabilities/xss_r/
high:xss.reflected http://host.docker.internal:4280/vulnerabilities/xss_s/
```

Esto confirma, sin simulacion, que: el formulario se descubrio, el parametro se
identifico, el modulo correspondiente corrio, la peticion HTTP real llego a DVWA, la
respuesta llego a la logica de deteccion, la evidencia se evaluo, y el hallazgo quedo
guardado (consultado despues via `/api/v1/scans/:id/findings`).

## Lo que NO se cubrio con una prueba automatizada
- No existe todavia una prueba de integracion automatizada que levante DVWA en Docker
  como parte de la corrida de `jest` (la verificacion final fue manual, con el script
  de PowerShell). Si se agrega mas adelante, se recomienda que sea un paso de CI
  separado y marcado como lento, no parte de la suite rapida de 120 pruebas.
- No se probo XSS almacenado de forma independiente del escaneo completo (solo se
  observo el hallazgo `xss.reflected` en `/vulnerabilities/xss_s/`, que es la pagina de
  XSS almacenado de DVWA pero detectado por la regla de XSS reflejado existente).
