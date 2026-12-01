# Kiro Multi-Agent Setup

Versión verificada: kiro-cli 3.0.0 (`kiro-cli agent validate` salió con código 0 para un agente; el resto se generó con el mismo script y no imprimió errores).

## Agentes (`.kiro/agents/*.json`)
Generados por `scripts/dev/gen_agents.py` (fuente única; editar el script y regenerar).

| Agente | Escribe | Shell | Modelo recomendado (manual) |
|---|---|---|---|
| sentinel-architect | sí | no | más fuerte |
| security-researcher | docs | no | económico |
| backend-engineer | sí | sí | estándar |
| frontend-engineer | sí | sí | económico |
| scanner-engineer | sí | sí | estándar |
| log-intelligence | sí | sí | estándar |
| ai-engineer | sí | sí | más fuerte |
| devops-engineer | sí | sí | estándar |
| qa-engineer | sí | sí | económico |
| security-reviewer | **no** (solo lectura) | no | más fuerte |

- `model` queda en `null`: no se asume cambio automático de modelo.
- `allowedTools` solo incluye lectura y reporte. Escribir y ejecutar shell piden aprobación.
- Solo `sentinel-architect` tiene `delegate`, limitado a los otros 9 agentes.
- `includeMcpJson: false`, sin servidores MCP: mínimo privilegio.

## Steering (`.kiro/steering/`)
architecture, security, typescript, collaboration, backend, frontend, docker, testing, scanners, docs-standards. Cada agente carga 4 comunes y los propios de su rol.

## Skills (`.kiro/skills/`)
9 skills: sentinel-architecture, web-security-testing, scanner-integration, log-analysis, secure-node-development, docker-security, database-engineering, automated-testing, security-review.

## Hooks
`postToolUse` sobre `write` ejecuta `scripts/hooks/secret_scan.py`. Es determinista, no llama a un agente, no hace bucles.
Prueba real: sin archivo → exit 0; archivo con `password = "..."` → exit 1 con aviso.

## Estrategia de ejecución
- Máximo 3 agentes de implementación; con RAM justa, en serie.
- Orden: análisis → diseño → implementación → integración → revisión (máx. 3 iteraciones).

## NOT VERIFIED
- Que Kiro cargue los hooks y `delegate.allowedAgents` con este esquema exacto en una sesión real.
- Directorio `.kiro/workflows/`: no creado, no hay formato soportado confirmado.
- Que el hook reciba `tool_input.path` en el formato asumido.
