# Colaboracion entre agentes
- Cada agente edita solo los archivos que se le asignan. Nunca dos agentes en el mismo archivo.
- Maximo 3 agentes de implementacion a la vez; menos si `resource_status` marca memoria justa.
- Reporte final de cada agente: objetivo, archivos, decisiones, pruebas, resultados, problemas, dependencias, riesgos.
- Resultados de pruebas: PASS / FAIL / NOT_RUN / BLOCKED segun salida real. Jamas inventar.
- Revision: security-reviewer devuelve APPROVED o NEEDS_CHANGES. Maximo 3 iteraciones, luego escalar al usuario.
- Un commit por cambio importante.
