import { spawn } from 'node:child_process';
import { Injectable, Logger } from '@nestjs/common';
import { Intensity } from './intensity';
import { ScopeViolation, validateAny } from './pinned-http';
import { EngineResult, NormalizedFinding, ScanContext, SeverityLevel } from './scanner-engine';

export interface SqlmapContext extends ScanContext {
  intensity: Intensity;
  /** Ruta al script/binario dentro del contenedor. Inyectable para pruebas. */
  binaryPath?: string;
  /** Argumentos previos al binario (ej. ['/path/script.js'] para invocar `node script.js`). Solo pruebas. */
  binaryArgsPrefix?: string[];
  /** Resolver DNS inyectable; por defecto usa DNS real. Solo pruebas. */
  resolver?: import('../scope').Resolver;
}

/**
 * sqlmap no tiene salida JSON nativa: solo texto e informes en --output-dir. Para un
 * parametro vulnerable imprime UN solo "Parameter: id (GET)" seguido de VARIOS bloques
 * Type/Title/Payload, uno por tecnica de inyeccion encontrada (confirmado contra una
 * corrida real):
 *   Parameter: id (GET)
 *       Type: boolean-based blind
 *       Title: ...
 *       Payload: id=1 AND 1=1
 *
 *       Type: error-based
 *       Title: ...
 *       Payload: id=1 AND ...
 * Se parsea en dos pasos: primero se encuentra cada bloque "Parameter: X (METHOD)"
 * y el texto hasta el siguiente "Parameter:" o el separador final "---"; luego, dentro
 * de ese texto, cada bloque Type/Title/Payload por separado.
 */
const PARAM_BLOCK_RE = /Parameter:\s*(\S+)\s*\(([A-Za-z]+)\)\s*\n([\s\S]*?)(?=\nParameter:|\n---|\n\[|$)/g;
const TYPE_BLOCK_RE = /Type:\s*(.+)\s*\n\s*Title:\s*(.+)\s*\n\s*Payload:\s*(.+)/g;

/** sqlmap no reporta severidad: toda inyeccion SQL confirmada se trata como alta por defecto. */
const TYPE_SEVERITY: Record<string, SeverityLevel> = {
  'boolean-based blind': 'high',
  'error-based': 'critical',
  'time-based blind': 'high',
  'union query': 'critical',
  'stacked queries': 'critical',
  'inline query': 'high',
};

/** Nivel de riesgo/prueba de sqlmap por intensidad: nunca risk>1 (nada destructivo, nada de --os-shell). */
const LEVELS: Record<Intensity, { level: number; risk: number; timeoutSec: number }> = {
  low: { level: 1, risk: 1, timeoutSec: 60 },
  medium: { level: 2, risk: 1, timeoutSec: 180 },
  high: { level: 3, risk: 1, timeoutSec: 300 },
  aggressive: { level: 3, risk: 1, timeoutSec: 480 },
};

/**
 * Motor de terceros: sqlmap (GPLv2), especialista en inyeccion SQL. Binario oficial,
 * sin acceso a Docker ni a la red del host. ScopeGuard valida el objetivo antes de
 * invocar el binario; sqlmap nunca elige su propio objetivo. Solo deteccion
 * (--batch, sin --os-shell, --dump, ni otra opcion de explotacion): risk se fija en 1
 * siempre, nunca mas, para no modificar ni extraer datos reales del objetivo. Sus
 * hallazgos entran siempre como "needs_verification", nunca "confirmed".
 */
@Injectable()
export class SqlmapEngine {
  private readonly log = new Logger('SqlmapEngine');
  readonly id = 'sqlmap';
  readonly version = 'unknown'; // se resuelve por corrida, desde el banner de sqlmap

  async run(ctx: SqlmapContext, signal: AbortSignal): Promise<EngineResult> {
    const v = await validateAny(ctx.targetUrl, ctx.policies, ctx.resolver);
    if ('reason' in v) throw new ScopeViolation(v.reason, ctx.targetUrl);

    const bin = ctx.binaryPath ?? '/usr/local/bin/sqlmap';
    const argsPrefix = ctx.binaryArgsPrefix ?? [];
    const cfg = LEVELS[ctx.intensity];
    const args = [
      ...argsPrefix,
      '-u', ctx.targetUrl,
      '--batch', // nunca pide confirmacion interactiva
      '--level', String(cfg.level),
      '--risk', String(cfg.risk),
      '--timeout', '8',
      '--retries', '1',
      '--disable-coloring',
      '--no-cast', // respuestas crudas, mas facil de parsear
      '--skip-waf',
    ];

    const out = await this.runProcess(bin, args, cfg.timeoutSec * 1000, signal);
    const text = out.join('\n');
    const findings = this.parse(text, ctx.targetUrl);
    return {
      engine: this.id,
      version: this.readVersion(text),
      findings,
      coverage: {
        intensity: ctx.intensity,
        level: cfg.level,
        risk: cfg.risk,
        rawLines: out.length,
        limits: 'Solo deteccion (--batch, risk=1). Sin --os-shell, --dump ni explotacion real.',
      },
    };
  }

  private parse(text: string, fallbackEndpoint: string): NormalizedFinding[] {
    const findings: NormalizedFinding[] = [];
    let pm: RegExpExecArray | null;
    PARAM_BLOCK_RE.lastIndex = 0;
    while ((pm = PARAM_BLOCK_RE.exec(text)) !== null) {
      const [, param, method, body] = pm;
      let tm: RegExpExecArray | null;
      TYPE_BLOCK_RE.lastIndex = 0;
      while ((tm = TYPE_BLOCK_RE.exec(body)) !== null) {
        const [, type, title, payload] = tm;
        const sev = TYPE_SEVERITY[type.trim().toLowerCase()] ?? 'high';
        findings.push({
          ruleId: `sqlmap.${type.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          title: `Inyeccion SQL (${type.trim()}) en parametro ${param}`,
          description: title.trim(),
          severity: sev,
          cwe: 'CWE-89',
          owasp: 'A03:2021',
          endpoint: fallbackEndpoint,
          parameter: param,
          evidence: {
            method: method.trim(),
            type: type.trim(),
            // Nunca el payload sin acotar; mismo criterio que Nuclei/Dalfox.
            payload: payload.trim().slice(0, 300),
          },
          remediation: 'Usar consultas parametrizadas; nunca concatenar entrada de usuario en SQL.',
        });
      }
    }
    return findings;
  }

  /** sqlmap imprime su version entre llaves en el banner ASCII, ej. "{1.10.12.5#dev}". */
  private readVersion(text: string): string {
    const m = /\{([\d.]+(?:#\w+)?)\}/.exec(text);
    return m?.[1] ?? 'unknown';
  }

  private runProcess(bin: string, args: string[], timeoutMs: number, signal: AbortSignal): Promise<string[]> {
    return new Promise((resolve, reject) => {
      const child = spawn(bin, args, { signal, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      let err = '';
      const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
      child.stdout.on('data', (d: Buffer) => {
        out += d.toString('utf8');
      });
      child.stderr.on('data', (d: Buffer) => {
        err += d.toString('utf8');
      });
      child.on('error', (e) => {
        clearTimeout(timer);
        reject(e);
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0 && code !== null) this.log.warn(`sqlmap exit=${code}: ${err.slice(0, 300)}`);
        resolve(out.split('\n'));
      });
    });
  }
}
