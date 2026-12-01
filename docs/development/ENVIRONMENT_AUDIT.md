# Environment Audit — SENTINEL AI

Fecha: 2026-12-01. Fuente: comandos reales ejecutados en el host.

| Item | Valor |
|---|---|
| OS | Windows 11 Enterprise 10.0.26300 |
| CPU | i7-1165G7, 8 hilos lógicos |
| RAM | 15.7 GB total, ~0.1 GB libre al auditar (CRÍTICO) |
| Disco C: | 225.5 GB libres |
| Docker | 26.1.4 (Desktop) |
| Docker Compose | v2.27.1-desktop.1 |
| Node.js | v22.14.0 |
| npm | 10.9.2 |
| pnpm | no instalado |
| Git | 2.46.0.windows.1 |
| Python | 3.12.7 |
| kiro-cli | 3.0.0 |

## Repositorio
`c:\project_local\sentinel` está vacío. No hay git init, ni `.kiro/`. Proyecto nuevo.

## Kiro
`~/.kiro` contiene: agents, powers, settings, sessions, extensions (nivel usuario). Nivel proyecto: nada todavía.

## Restricciones
- Memoria libre crítica: sin builds pesados, sin ZAP/Nuclei en paralelo, máx. 1 agente a la vez hasta que suba.
- Netskope puede interceptar TLS (visto en otros proyectos): puede requerir CA corporativa en contenedores.
- ZAP (JVM) necesita ~1–2 GB: NOT VERIFIED que el host lo soporte ahora.

## NOT VERIFIED
- MCP servers disponibles, permisos de ejecución, formato exacto de agentes en kiro-cli 3.0.0 (se revisa en ACTION 3).
