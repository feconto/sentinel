import { spawn } from 'node:child_process';
import { readFile, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Injectable, Logger } from '@nestjs/common';
import { Intensity } from './intensity';
import { ScopeViolation, validateAny } from './pinned-http';
import { EngineResult, NormalizedFinding, ScanContext, SeverityLevel } from './scanner-engine';

export interface DalfoxContext extends ScanContext {
  intensity: Intensity;
  /** Ruta al binario dentro del contenedor. Inyectable para pruebas. */
  binaryPath?: string;
  /** Argumentos previos al binario (ej. ['/path/script.js'] para invocar `node script.js`). Solo pruebas. */
  binaryArgsPrefix?: string[];
  /** Resolver DNS inyectable; por defecto usa DNS real. Solo pruebas. */
  resolver?: import('../scope').Resolver;
}

interface DalfoxFinding {
  type?: string; // V, A, R, I
  severity?: string;
  cwe?: string;
  data?: string; // PoC URL
  param?: string;
  payload?: string;
  evidence?: string;
  message_str?: string;
  inject_type?: string;
  location?: string;
  method?: string;
}

interface DalfoxReport {
  findings?: DalfoxFinding[];
  meta?: { dalfox_version?: string; total_requests?: number; incomplete?: boolean };
}

const SEVERITY_MAP: Record<string, SeverityLevel> = {
  critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info',
};

/**
 * Nivel de PoC aceptado por intensidad: en bajo/medio solo XSS que Dalfox confirma
 * explotable (V); en alto/agresivo se incluyen tambien los flujos AST estaticos (A).
 * R (solo reflejado, sin verificar) y las librerias JS desactualizadas quedan fuera
 * siempre: demasiado ruido para un hallazgo automatico sin revision humana.
 */
const POC_LEVEL: Record<Intensity, { onlyPoc: string; workers: number; timeoutSec: number }> = {
  low: { onlyPoc: 'v', workers: 20, timeoutSec: 60 },
  medium: { onlyPoc: 'v', workers: 40, timeoutSec: 120 },
  high: { onlyPoc: 'v,a', workers: 60, timeoutSec: 240 },
  aggressive: { onlyPoc: 'v,a', workers: 100, timeoutSec: 420 },
};

/**
 * Motor de terceros: Dalfox (MIT), especialista en XSS. Binario oficial, sin acceso
 * a Docker ni a la red del host. ScopeGuard valida el objetivo antes de invocar el
 * binario; Dalfox nunca elige su propio objetivo. Sus hallazgos entran siempre como
 * "needs_verification", nunca "confirmed" (regla de seguridad del proyecto), aun
 * cuando Dalfox mismo los marque como tipo "V" (vulnerable).
 */
@Injectable()
export class DalfoxEngine {
  private readonly log = new Logger('DalfoxEngine');
  readonly id = 'dalfox';
  readonly version = 'unknown'; // se resuelve por corrida, desde meta.dalfox_version del reporte

  async run(ctx: DalfoxContext, signal: AbortSignal): Promise<EngineResult> {
    const v = await validateAny(ctx.targetUrl, ctx.policies, ctx.resolver);
    if ('reason' in v) throw new ScopeViolation(v.reason, ctx.targetUrl);

    const bin = ctx.binaryPath ?? '/usr/local/bin/dalfox';
    const argsPrefix = ctx.binaryArgsPrefix ?? [];
    const cfg = POC_LEVEL[ctx.intensity];
    const outFile = join(tmpdir(), `dalfox-${ctx.scanId}-${Date.now()}.json`);
    const args = [
      ...argsPrefix,
      'url', ctx.targetUrl,
      '--format', 'json',
      '--output', outFile,
      '--silence',
      '--no-color',
      '--only-poc', cfg.onlyPoc,
      '--workers', String(cfg.workers),
      '--timeout', '8', // segundos por peticion individual
      // Sin -b/--blind-oob: Dalfox no manda ningun callback de blind XSS fuera de
      // la red del escaner a menos que se le pida explicitamente con esas flags.
    ];

    try {
      await this.runProcess(bin, args, cfg.timeoutSec * 1000, signal);
      const report = await this.readReport(outFile);
      const findings: NormalizedFinding[] = (report.findings ?? [])
        .map((f) => this.toFinding(f, ctx.targetUrl))
        .filter((f): f is NormalizedFinding => f !== null);
      return {
        engine: this.id,
        // La version se lee solo del reporte de cada corrida: "dalfox version" en esta
        // imagen puede intentar resolver "version" como si fuera un objetivo de red, asi
        // que nunca se invoca por separado.
        version: report.meta?.dalfox_version ?? 'unknown',
        findings,
        coverage: {
          intensity: ctx.intensity,
          onlyPoc: cfg.onlyPoc,
          workers: cfg.workers,
          totalRequests: report.meta?.total_requests ?? 0,
          incomplete: report.meta?.incomplete ?? false,
          limits: 'Solo tipos V/A (XSS confirmado o deteccion estatica). Sin -b/--blind-oob: sin callbacks externos.',
        },
      };
    } finally {
      await unlink(outFile).catch(() => undefined);
    }
  }

  /** Lee el reporte JSON escrito por --output; un archivo ausente o invalido cuenta como sin hallazgos. */
  private async readReport(path: string): Promise<DalfoxReport> {
    try {
      const raw = await readFile(path, 'utf8');
      return JSON.parse(raw) as DalfoxReport;
    } catch {
      return {};
    }
  }

  private toFinding(f: DalfoxFinding, fallbackEndpoint: string): NormalizedFinding | null {
    if (!f.data && !f.param) return null;
    const sev = SEVERITY_MAP[(f.severity ?? 'info').toLowerCase()] ?? 'info';
    return {
      ruleId: `dalfox.${f.inject_type ?? f.type ?? 'xss'}`,
      title: `XSS (${f.type ?? '?'}) en parametro ${f.param ?? 'desconocido'}`,
      description: f.evidence ?? f.message_str ?? 'Dalfox detecto una posible inyeccion de XSS.',
      severity: sev,
      cwe: f.cwe,
      owasp: undefined,
      endpoint: f.data ?? fallbackEndpoint,
      parameter: f.param,
      evidence: {
        type: f.type,
        detectionMethod: f.location,
        method: f.method,
        // Nunca el payload completo sin acotar: igual de espiritu que Nuclei.
        payload: f.payload?.slice(0, 300),
      },
      remediation: undefined,
    };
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
        if (code !== 0 && code !== null) this.log.warn(`dalfox exit=${code}: ${err.slice(0, 300)}`);
        resolve(out.split('\n'));
      });
    });
  }
}
