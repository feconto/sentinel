import { spawn } from 'node:child_process';
import { Injectable, Logger } from '@nestjs/common';
import { Intensity } from './intensity';
import { ScopeViolation, validateAny } from './pinned-http';
import { EngineResult, NormalizedFinding, ScanContext, SeverityLevel } from './scanner-engine';

export interface NucleiContext extends ScanContext {
  intensity: Intensity;
  /** Ruta al binario dentro del contenedor. Inyectable para pruebas. */
  binaryPath?: string;
  /** Argumentos previos al binario (ej. ['/path/script.js'] para invocar `node script.js`). Solo pruebas. */
  binaryArgsPrefix?: string[];
  /** Resolver DNS inyectable; por defecto usa DNS real. Solo pruebas. */
  resolver?: import('../scope').Resolver;
  /**
   * Carpeta de plantillas dentro del contenedor. La imagen oficial de Nuclei no
   * trae plantillas: sin esto, el binario falla con "no templates provided for
   * scan". Por defecto usa las clonadas en el build (/opt/nuclei-templates).
   */
  templatesDir?: string;
}

interface NucleiJsonLine {
  'template-id'?: string;
  'template-url'?: string;
  info?: {
    name?: string;
    severity?: string;
    description?: string;
    classification?: { 'cwe-id'?: string[] };
    remediation?: string;
  };
  'matched-at'?: string;
  host?: string;
  type?: string;
  'extracted-results'?: string[];
}

const SEVERITY_MAP: Record<string, SeverityLevel> = {
  info: 'info', low: 'low', medium: 'medium', high: 'high', critical: 'critical', unknown: 'info',
};

/** Plantillas excluidas por defecto: nada que tumbe el servicio ni haga ruido de red masivo. */
const EXCLUDED_TAGS = ['dos', 'intrusive', 'fuzz'];

/** Tope de plantillas/tiempo por intensidad, igual de espiritu que el resto de SENTINEL. */
const RATE_LIMIT: Record<Intensity, { rateLimit: number; timeoutSec: number; templates: string[] }> = {
  low: { rateLimit: 10, timeoutSec: 60, templates: ['exposures', 'misconfiguration', 'default-logins'] },
  medium: { rateLimit: 20, timeoutSec: 180, templates: ['exposures', 'misconfiguration', 'default-logins', 'vulnerabilities', 'cves'] },
  high: { rateLimit: 40, timeoutSec: 300, templates: ['exposures', 'misconfiguration', 'default-logins', 'vulnerabilities', 'cves', 'takeovers'] },
  aggressive: { rateLimit: 80, timeoutSec: 600, templates: [] }, // [] = todas las categorias no excluidas
};

/**
 * Motor de terceros: ProjectDiscovery Nuclei (MIT), binario oficial, sin acceso a Docker
 * ni a la red del host. Solo corre contra el objetivo ya validado por ScopeGuard; el
 * binario nunca elige su propio objetivo. Sus hallazgos entran como "needs_verification",
 * nunca "confirmed", porque Nuclei puede dar falsos positivos (regla de seguridad del proyecto).
 */
@Injectable()
export class NucleiEngine {
  private readonly log = new Logger('NucleiEngine');
  readonly id = 'nuclei';
  readonly version = 'unknown'; // se resuelve en run() con `nuclei -version`

  async run(ctx: NucleiContext, signal: AbortSignal): Promise<EngineResult> {
    const v = await validateAny(ctx.targetUrl, ctx.policies, ctx.resolver);
    if ('reason' in v) throw new ScopeViolation(v.reason, ctx.targetUrl);

    const bin = ctx.binaryPath ?? '/usr/local/bin/nuclei';
    const argsPrefix = ctx.binaryArgsPrefix ?? [];
    const templatesDir = ctx.templatesDir ?? '/opt/nuclei-templates';
    const cfg = RATE_LIMIT[ctx.intensity];
    const args = [
      ...argsPrefix,
      '-target', ctx.targetUrl,
      '-templates', templatesDir,
      '-jsonl',
      '-silent',
      '-no-color',
      '-etags', EXCLUDED_TAGS.join(','),
      '-rate-limit', String(cfg.rateLimit),
      '-timeout', '8',
      '-no-interactsh', // sin salidas fuera de la red del escaner
      '-disable-update-check',
      // Sin -update-templates/-ut: Nuclei no descarga nada en tiempo de scan por
      // defecto, usa las plantillas fijadas en el build (-templates arriba).
    ];
    if (cfg.templates.length) args.push('-tags', cfg.templates.join(','));

    const lines = await this.runProcess(bin, args, cfg.timeoutSec * 1000, signal);
    const findings: NormalizedFinding[] = [];
    for (const raw of lines) {
      const parsed = this.parseLine(raw);
      if (parsed) findings.push(parsed);
    }
    return {
      engine: this.id,
      version: await this.readVersion(bin, argsPrefix, signal),
      findings,
      coverage: {
        intensity: ctx.intensity,
        rateLimit: cfg.rateLimit,
        templateTags: cfg.templates,
        excludedTags: EXCLUDED_TAGS,
        rawLines: lines.length,
        limits: 'Plantillas con etiquetas dos/intrusive/fuzz excluidas. Sin interactsh (sin callbacks externos).',
      },
    };
  }

  private parseLine(raw: string): NormalizedFinding | null {
    let j: NucleiJsonLine;
    try {
      j = JSON.parse(raw);
    } catch {
      return null;
    }
    const sev = SEVERITY_MAP[(j.info?.severity ?? 'info').toLowerCase()] ?? 'info';
    const endpoint = j['matched-at'] ?? j.host ?? '';
    if (!endpoint) return null;
    return {
      ruleId: `nuclei.${j['template-id'] ?? 'unknown'}`,
      title: j.info?.name ?? j['template-id'] ?? 'Hallazgo de Nuclei',
      description: j.info?.description ?? 'Plantilla de Nuclei coincidio con la respuesta del objetivo.',
      severity: sev,
      cwe: j.info?.classification?.['cwe-id']?.[0],
      owasp: undefined,
      endpoint,
      evidence: {
        templateId: j['template-id'],
        templateUrl: j['template-url'],
        matcherType: j.type,
        // Nunca el cuerpo completo: solo resultados extraidos, acotados.
        extracted: (j['extracted-results'] ?? []).slice(0, 5).map((s) => s.slice(0, 200)),
      },
      remediation: j.info?.remediation,
    };
  }

  private async readVersion(bin: string, argsPrefix: string[], signal: AbortSignal): Promise<string> {
    try {
      const lines = await this.runProcess(bin, [...argsPrefix, '-version'], 10_000, signal, false);
      const m = /Nuclei Engine Version:\s*(\S+)/.exec(lines.join('\n'));
      return m?.[1] ?? 'unknown';
    } catch {
      return 'unknown';
    }
  }

  /** `jsonlOnly=true` (por defecto) conserva solo lineas que parecen JSON; en falso devuelve todo stdout crudo. */
  private runProcess(
    bin: string,
    args: string[],
    timeoutMs: number,
    signal: AbortSignal,
    jsonlOnly = true,
  ): Promise<string[]> {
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
        if (code !== 0 && code !== null) this.log.warn(`nuclei exit=${code}: ${err.slice(0, 300)}`);
        const allLines = out.split('\n');
        resolve(jsonlOnly ? allLines.filter((l) => l.trim().startsWith('{')) : allLines);
      });
    });
  }
}
