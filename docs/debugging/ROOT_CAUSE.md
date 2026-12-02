# Root Cause Report

## 1. Que fallo
El escaneo agresivo de punta a punta contra DVWA no reportaba SQL Injection ni XSS,
aunque las reglas de deteccion existian y funcionaban en pruebas aisladas.

## 2. Por que fallo (causa principal)
**El rastreador (crawler) seguia el enlace "Logout" del menu de DVWA durante el
rastreo normal, cerrando la sesion autenticada a mitad del escaneo.** Todo lo que
el motor hacia despues de esa visita — incluido el modulo que prueba parametros,
que corre al final del flujo — operaba con una sesion ya invalida. Cada peticion
devolvia una redireccion a `login.php` (302, cuerpo vacio), igual para la peticion
normal que para la peticion con el payload de ataque, asi que ninguna regla de
deteccion podia encontrar una diferencia que disparara un hallazgo.

Se encontraron 3 causas secundarias que agravaban o enmascaraban el problema:

- **Boton "Submit" excluido del formulario.** El extractor de formularios descartaba
  los botones de tipo `submit` por considerarlos irrelevantes. DVWA exige el nombre y
  valor exactos del boton (`Submit=Submit`) para ejecutar la consulta SQL de la
  pagina; sin el, el codigo PHP nunca llega a construir la consulta.
- **Fragmento `#` sin quitar.** DVWA pone `action="#"` en sus formularios. Al resolver
  esa accion contra la URL base y agregar los parametros de la prueba, el fragmento
  quedaba al final de la URL armada. Un navegador nunca manda el fragmento al
  servidor, pero el cliente HTTP de Node si lo hacia, lo que alteraba la query vista
  por DVWA.
- **Cookie del ajuste de seguridad nunca se guardaba.** El paso que fija el nivel de
  seguridad de DVWA en "Bajo" (necesario porque DVWA guarda ese nivel en una cookie
  de sesion, no en la cuenta) mandaba el POST correcto, pero nunca llamaba a
  `jar.absorb()` con la respuesta. La cookie `security=low` que el servidor devolvia
  se perdia, y el resto del escaneo seguia viendo el nivel mas estricto ("Imposible").

## 3. Donde fallo (archivos y funciones)
| Causa | Archivo | Funcion |
|---|---|---|
| Logout seguido por el rastreador | `apps/api/src/modules/scanner-engines/web-modules.ts` | `crawl()` |
| Boton submit excluido | `apps/api/src/modules/scanner-engines/web-modules.ts` | `extractForms()` |
| Fragmento `#` sin quitar | `apps/api/src/modules/scanner-engines/web-modules.ts` (accion del formulario) y `http-client.ts` (defensa general) | `extractForms()`, `createClient()` |
| Cookie del ajuste no absorbida | `apps/api/src/modules/scanner-engines/web-audit.engine.ts` | `runPostLoginSetup()` |

## 4. Como se reprodujo
Se aislo cada etapa con scripts de un solo uso ejecutados dentro del contenedor real
(`docker exec sentinel-sentinel-api-1 node ...`), llamando a las funciones compiladas
reales (`dist/`), nunca a copias:
1. Se confirmo que la imagen Docker en ejecucion tenia el codigo fuente mas reciente
   (`docker images`, `docker run ... cat src/...`).
2. Se replico el motor completo (`WebAuditEngine.run()`) con las mismas credenciales,
   el mismo nivel de intensidad y el mismo objetivo que usa el escaneo real.
3. Se aislo `crawl()` para listar las paginas visitadas: `logout.php` aparecia en la
   lista.
4. Se agrego una traza temporal (variable de entorno `SENTINEL_DEBUG_PROBES`) dentro de
   `parameterProbes()` para ver el `status` y `location` de cada peticion real: todas
   devolvian `302` a `login.php` tras la visita a logout.
5. Una vez corregido el logout, se repitio el proceso y aparecieron el bug del boton
   submit y el del fragmento, cada uno aislado con el mismo metodo.

## 5. Que se cambio
1. `crawl()`: una URL cuyo *pathname* coincide con `/\b(log[-_]?out|sign[-_]?out)\b/i`
   nunca se visita ni se agrega a la cola, en ningun punto del rastreo.
2. `extractForms()`: los botones de tipo `submit` ya se incluyen en `fields`/`fieldValues`
   con su nombre y valor reales; se agrego `submitFields` para que el modulo de pruebas
   los mande siempre pero nunca los ataque.
3. `extractForms()` y `createClient()`: el fragmento (`#...`) se quita de la URL antes
   de construir la peticion real, en dos capas (al resolver la accion del formulario, y
   como defensa general en el cliente HTTP, por si cualquier otro codigo arma una URL
   con fragmento).
4. `WebAuditEngine.runPostLoginSetup()`: ahora absorbe la cookie de la respuesta del
   GET inicial y del POST final con `jar.absorb()`, igual que ya hacia el flujo de login.
5. Se agrego tambien, en una iteracion anterior de este mismo trabajo, el refresco del
   token anti-CSRF por campo antes de cada envio real (necesario porque algunos
   formularios si cambian su token en cada peticion), aunque no fue la causa de este
   problema especifico en `/vulnerabilities/sqli/` (ese formulario no usa token).

## 6. Por que el cambio corrige el problema
Con el logout nunca visitado, la sesion autenticada se mantiene valida durante todo el
rastreo y las pruebas de parametros. Con el boton submit incluido y el fragmento fuera
de la URL, la peticion que DVWA recibe es identica a la que un navegador real mandaria
al enviar el formulario. Con la cookie del nivel de seguridad conservada, DVWA ejecuta
la logica vulnerable de verdad (nivel "Bajo") en vez de la version segura
("Imposible"). Las cuatro condiciones son necesarias juntas: faltando cualquiera, el
escaneo vuelve a fallar en silencio.

## 7. Que pruebas demuestran la correccion
- `passive.spec.ts`: "never visits a logout link found while crawling" — confirma que
  el crawler nunca agrega ni visita una URL de logout.
- `passive.spec.ts`: "strips a bare '#' form action" y "keeps the submit button
  name/value in probeTargets params but marks it as skipFields" — confirman el boton
  submit y el fragmento.
- `passive.spec.ts`: "createClient strips URL fragments" — confirma la defensa general
  en el cliente HTTP.
- `web-audit.spec.ts`: "reads a fresh token from formUrl, posts it, and keeps the
  cookie the server sets for the rest of the scan" — confirma que la cookie del ajuste
  de seguridad se conserva.
- `web-audit.spec.ts`: "detects SQLi on a form that only runs its query when the
  submit button name/value is present (DVWA-real behavior)" — reproduce el bug
  especifico encontrado y confirma la deteccion.
- **Prueba en vivo, de punta a punta, contra el laboratorio DVWA real** (no simulado):
  escaneo agresivo completo, resultado `18 hallazgos`, incluidos:
  - `sqli.error-based` en `/vulnerabilities/sqli/` y `/vulnerabilities/brute/`
  - `xss.reflected` en `/vulnerabilities/xss_r/`, `/vulnerabilities/xss_s/`,
    `/vulnerabilities/csp/`
  - `cmdi.echo-based` en `/vulnerabilities/exec/`, `/vulnerabilities/fi/`,
    `/vulnerabilities/cryptography/`
- Suite completa: 120 de 120 pruebas automaticas en verde (antes de este trabajo: 117).

## 8. Limitaciones que quedan
- El crawler solo excluye logout por el patron del *pathname*; una app que use un
  nombre de ruta muy distinto para cerrar sesion no quedaria cubierta automaticamente.
- El fix de la cookie de `postLoginSetup` es generico (sirve para cualquier app con un
  paso extra tras el login), pero el paso en si (fijar `security=low`) sigue siendo
  especifico de DVWA y vive en `scans.service.ts` detras de la variable de entorno
  `LAB_DVWA_HOST`; no aplica a objetivos reales.
- SQLi solo se detecta si el motor de base de datos expone el mensaje de error en el
  cuerpo de la respuesta (deteccion "error-based"); una inyeccion ciega (sin mensaje
  visible) no se detectaria con las reglas actuales.
- No se probo el escaneo contra una segunda aplicacion distinta de DVWA; la correccion
  del logout y el boton submit se razonan como generales, pero solo se verificaron en
  este laboratorio.
