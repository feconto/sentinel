# DVWA Scan Investigation

Fecha: 2026-12-02. Objetivo: encontrar por que el escaneo agresivo de punta a punta no
detectaba SQLi ni XSS en DVWA, aunque un script aparte si lo lograba.

## Flujo real, confirmado paso a paso

```
Frontend (Scan Center)
  -> POST /projects/:id/scans  (scans.controller.ts)
  -> ScansService.start()       crea el registro Scan, guarda credenciales SOLO en memoria
  -> ScansService.execute()     arma las policies del scope, llama al motor
  -> WebAuditEngine.run()
       1. attemptLogin()        prueba credenciales, confirma contra una pagina protegida
       2. runPostLoginSetup()   fija security=low en la MISMA sesion (jar) del login
       3. primera peticion a la pagina de inicio (analisis pasivo)
       4. crawl()               rastrea hasta maxPages/maxDepth, descubre forms y probeTargets
       5. sensitivePaths / httpMethods / cors / checkPageContent
       6. parameterProbes()     para cada probeTarget: XSS, SQLi, redirect, cmdi, SSTI
  -> Resultados -> Finding.createMany (Prisma) -> estado inicial "detected"
  -> Frontend lee /scans/:id y /scans/:id/findings
```

Cada paso se verifico en vivo con `docker exec` dentro del contenedor `sentinel-api-1`,
llamando a las funciones reales del `dist/` compilado, no a copias ni mocks.

## Lo que se encontro funcionando bien desde el principio
- ScopeGuard / validacion de alcance: nunca fue la causa.
- Login generico: funciona, confirmado con pruebas unitarias y en vivo.
- Rastreo (crawler): visita 36-37 paginas reales con sesion.
- Deteccion de rutas sensibles, cabeceras, CORS, metodos HTTP: sin relacion con el problema.

## Los 4 bugs reales encontrados (ver ROOT_CAUSE.md para el detalle de cada uno)
1. El rastreador seguia el enlace de "Logout", matando la sesion a mitad del escaneo.
2. Los formularios excluian el boton "Submit", y DVWA exige su nombre/valor para ejecutar
   la consulta SQL de la pagina.
3. Un fragmento `#` quedaba en la URL de las acciones de formulario (`action="#"`), y
   Node.js lo mandaba al servidor, alterando la query que DVWA recibia.
4. El ajuste del nivel de seguridad de DVWA (`security.php`) no guardaba la cookie de
   respuesta en el "jar" de sesion del escaneo.

Los 4 se corrigieron. El escaneo agresivo de punta a punta ahora reporta 18 hallazgos
reales contra DVWA, incluidos SQLi y XSS. Ver evidencia en ROOT_CAUSE.md.
