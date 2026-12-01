# Evaluacion: Strix (usestrix/strix)

Fecha: 2026-12-02. Fuente: [README oficial](https://raw.githubusercontent.com/usestrix/strix/main/README.md) y busqueda web.
Nada de Strix esta instalado ni probado en este host.

## Que es

Agentes de IA autonomos que atacan una app como un pentester real: navegador, proxy HTTP (Caido),
shell, sandbox Python, y validan cada hallazgo con una prueba de concepto que corre de verdad.
Licencia Apache 2.0. CLI en Python (`pip install strix-agent` o binario standalone).

## Como corre

- Requiere Docker y una clave de API de un proveedor de LLM (OpenAI, Anthropic, Google, OpenRouter,
  Vercel AI Gateway, o un modelo local vía Ollama/LMStudio con `LLM_API_BASE`).
- `strix --target <ruta|URL|repo>` lanza un "Graph of Agents": agentes de reconocimiento, explotacion
  y post-explotacion que colaboran y encadenan hallazgos.
- Credenciales de login se pasan como texto libre en `--instruction`: `"Perform authenticated testing
  using credentials: user:pass"` — el LLM decide como usarlas, no hay un formato estructurado.
- Visor local: `strix view` levanta un dashboard en 127.0.0.1 con los hallazgos y el mapa de agentes.
- Se integra a CI (GitHub Actions) y a agentes de codigo (Claude Code, Cursor, Codex) via `skills add`.

## Encaja con SENTINEL AI

| Punto | Strix | SENTINEL AI (lo que construimos) |
|---|---|---|
| Objetivo | pentest ofensivo con PoC de explotacion real | plataforma defensiva: registrar, escanear, comparar, reportar |
| Motor de hallazgos | LLM decide que probar, en vivo, con shell y Python libres | reglas deterministas fijas (headers, SQLi por error, XSS reflejado, etc.) |
| Alcance/SSRF | no hay control de alcance documentado mas alla del target que le das | ScopeGuard obligatorio, bloqueo de redes privadas, validado con pruebas |
| Login | credenciales en texto libre a un LLM | formulario detectado, confirmado contra una pagina protegida, nunca se guardan |
| Auditabilidad | el LLM corre shell y Python sin lista fija de reglas | cada hallazgo viene de una regla con CWE/OWASP fijo, reproducible |
| Reglas del proyecto | — | "nunca ejecutar comandos del LLM sin control", "nunca escanear fuera del alcance" |

## Riesgos de integrarlo tal cual

1. **Choca con reglas no negociables del proyecto.** Los documentos de arquitectura y seguridad de
   SENTINEL dicen: "la IA no ejecuta comandos de shell ni hace peticiones libres" y "nunca trust AI
   conclusions without supporting evidence". Strix hace exactamente eso por diseño: el agente corre
   shell, Python y navegador con autonomia total guiado por un LLM.
2. **Sin ScopeGuard propio.** No tiene (documentado) el bloqueo de redes privadas/metadatos que
   construimos y probamos. Si se apunta mal, no hay una segunda capa de defensa como la nuestra.
3. **Dependencia de un LLM externo de pago** por escaneo, variable y no determinista: dos corridas
   contra el mismo objetivo pueden dar hallazgos distintos. Rompe el requisito de reproducibilidad.
4. **Superficie nueva de confianza**: ejecuta Python y shell arbitrarios dentro de su sandbox Docker;
   hay que confiar en que su aislamiento no se rompa, y en el propio LLM para no divagar o ser
   engañado por el contenido del sitio (prompt injection) — lo mismo contra lo que SENTINEL ya se
   protege en sus reglas de IA.

## Donde SI aporta (integracion acotada, no reemplazo)

- **Motor opcional adicional**, igual que se planeo con ZAP/Nuclei (Fase 3): un `ScannerEngine` mas,
  `sentinel-strix`, que se ejecuta DESPUES de que el ScopeGuard valide el objetivo, nunca antes. La
  plataforma sigue siendo quien decide que URL es valida; Strix solo ataca lo ya aprobado.
  - Se le pasaria el target ya validado y las credenciales ya resueltas (no url_de_usuario sin filtrar).
  - Sus hallazgos entrarian igual que los de ZAP/Nuclei: salida cruda guardada como evidencia, estado
    inicial `needs_verification`, nunca `confirmed` solo porque Strix lo diga.
  - Correrlo solo en el perfil mas agresivo ("full"), nunca en "passive"/"standard".
- **Referencia de diseno**: su idea de "Graph of Agents" (recon, exploit, post-exploit que comparten
  hallazgos) es un buen patron para como SENTINEL podria organizar sus propios modulos de escaneo mas
  adelante, sin tener que adoptar su runtime de IA libre.

## Recomendacion

No sustituye nuestro motor (`sentinel-web-audit`), que es deterministico, auditable, y ya tiene
ScopeGuard, SSRF, login generico y 110 pruebas reales pasando. Integrar Strix como motor OPCIONAL de
Fase 3+ es viable solo si:
1. Corre dentro de la red `scanner-net` ya aislada, sin acceso a la BD ni al socket Docker.
2. El ScopeGuard valida el target ANTES de invocarlo (Strix nunca elige su propio objetivo).
3. Sus hallazgos se marcan `needs_verification`, nunca `confirmed` automatico (regla ya existente).
4. Se usa solo con autorizacion explicita del usuario para ese escaneo (gasto de API de LLM, por eso
   no se habilita por defecto).

NOT VERIFIED: nunca se instalo ni se corrio Strix en este host. Esta evaluacion es solo de documentacion
publica. Antes de integrarlo habria que probarlo aislado contra el laboratorio DVWA y medir costo real.
