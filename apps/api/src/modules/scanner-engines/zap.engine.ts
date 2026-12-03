import { spawn } from 'node:child_process';
import { readFile, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { Injectable, Logger } from '@nestjs/common';
import { Intensity } from './intensity';
import { ScopeViolation, validateAny } from './pinned-http';
import { EngineResult, NormalizedFinding, ScanContext, SeverityLevel } from './scanner-engine';

export interface ZapContext extends ScanContext {
  intensity: Intensity;
  /**
   * Sobrescribe el ejecutable real a invocar (p. ej. `process.execPath` en pruebas,
   * para correr un shim de Node en vez del script Python real). El perfil logico
   * reportado en coverage.script (zap-baseline.py / zap-full-scan.py) no cambia.
   */
  scriptPath?: string;
  /** Argumentos previos al script (ej. para invocar un shim de pruebas). Solo pruebas. */
  binaryArgsPrefix?: string[];
  /** Resolver DNS inyectable; por defecto usa DNS real. Solo pruebas. */
  resolver?: import('../scope').Resolver;
  /**
   * Directorio donde zap-baseline.py/zap-full-scan.py resuelven TODA ruta de archivo
   * (-J, -r, etc.), siempre relativa a el (confirmado leyendo el script real: la
   * variable interna es literal "/zap/wrk/"). No es configurable en el script mismo;
   * este campo solo existe para poder usar una carpeta temporal en las pruebas.
   */
  workDir?: string;
}

interface ZapAlertInstance {
  uri?: string;
  method?: string;
  param?: string;
  attack?: string;
  evidence?: string;
}

interface ZapAlert {
  pluginid?: string;
  alert?: string;
  name?: string;
  riskcode?: string;
  confidence?: string;
  riskdesc?: string;
  desc?: string;
  solution?: string;
  cweid?: string;
  wascid?: string;
  instances?: ZapAlertInstance[];
  count?: string;
}

interface ZapSite {
  '@name'?: string;
  alerts?: ZapAlert[];
}

interface ZapReport {
  '@version'?: string;
  site?: ZapSite[];
}

/** riskcode de ZAP: 0=Info, 1=Low, 2=Medium, 3=High. Sin "critical": ZAP no distingue ese nivel. */
const RISK_SEVERITY: Record<string, SeverityLevel> = {
  '0': 'info', '1': 'low', '2': 'medium', '3': 'high',
};

/**
 * Perfil de ZAP por intensidad. Solo "baseline" (spider + passive, sin ataques activos)
 * en low/medium; "full" (activo) recien en high/aggressive, porque el active scan de
 * ZAP si envia payloads de ataque real contra el objetivo (igual de espiritu que subir
 * el "risk" de sqlmap).
 */
const ZAP_PROFILE: Record<Intensity, { script: 'zap-baseline.py' | 'zap-full-scan.py'; spiderMins: number; timeoutMin: number }> = {
  low: { script: 'zap-baseline.py', spiderMins: 1, timeoutMin: 3 },
  medium: { script: 'zap-baseline.py', spiderMins: 2, timeoutMin: 5 },
  high: { script: 'zap-full-scan.py', spiderMins: 3, timeoutMin: 10 },
  aggressive: { script: 'zap-full-scan.py', spiderMins: 5, timeoutMin: 20 },
};

/**
 * Motor de terceros: OWASP ZAP (Apache-2.0), DAST general. Imagen oficial
 * ghcr.io/zaproxy/zaproxy:stable, corre como proceso hijo del propio API cuando el
 * script esta disponible en el contenedor (Fase 2: contenedor separado via API REST
 * de ZAP, aun no implementado). ScopeGuard valida el objetivo antes de invocar el
 * script; ZAP nunca elige su propio objetivo. Sus hallazgos entran siempre como
 * "needs_verification", nunca "confirmed" (regla de seguridad del proyecto).
 *
 * NOTA (fase inicial, sin verificar en Docker todavia): baseline usa solo spider +
 * passive scan, sin payloads de ataque. full-scan (solo high/aggressive) SI manda
 * ataques activos reales; requiere el mismo cuidado que sqlmap risk>1.
 */
@Injectable()
export class ZapEngine {
  private readonly log = new Logger('ZapEngine');
  readonly id = 'zap';
  readonly version = 'unknown'; // se resuelve por corrida, desde el reporte JSON

  async run(ctx: ZapContext, signal: AbortSignal): Promise<EngineResult> {
    const v = await validateAny(ctx.targetUrl, ctx.policies, ctx.resolver);
    if ('reason' in v) throw new ScopeViolation(v.reason, ctx.targetUrl);

    const profile = ZAP_PROFILE[ctx.intensity];
    const bin = ctx.scriptPath ?? profile.script;
    const argsPrefix = ctx.binaryArgsPrefix ?? [];
    const workDir = ctx.workDir ?? '/zap/wrk';
    const outName = `zap-${ctx.scanId}-${Date.now()}.json`;
    const outFile = join(workDir, outName);
    const args = [
      ...argsPrefix,
      '-t', ctx.targetUrl,
      // -J se pasa como nombre relativo a workDir: el script ignora una ruta absoluta
      // distinta de /zap/wrk y siempre escribe ahi.
      '-J', outName,
      '-m', String(profile.spiderMins),
      '-T', String(profile.timeoutMin),
      '-I', // no falla el proceso por warnings; SENTINEL decide severidad, no el exit code
      '-s', // formato corto: sin PASS ni URLs de ejemplo repetidas
    ];

    try {
      await this.runProcess(bin, args, profile.timeoutMin * 60_000 + 30_000, signal);
      const report = await this.readReport(outFile);
      const findings = this.toFindings(report);
      return {
        engine: this.id,
        version: report['@version'] ?? 'unknown',
        findings,
        coverage: {
          intensity: ctx.intensity,
          // Perfil logico elegido (no la ruta real del ejecutable, que puede variar en pruebas).
          script: profile.script,
          spiderMins: profile.spiderMins,
          sitesScanned: report.site?.length ?? 0,
          limits:
            profile.script === 'zap-full-scan.py'
              ? 'Active scan: envia payloads de ataque reales (igual de espiritu que sqlmap risk>1).'
              : 'Baseline: solo spider + passive scan, sin payloads de ataque.',
        },
      };
    } finally {
      await unlink(outFile).catch(() => undefined);
    }
  }

  private toFindings(report: ZapReport): NormalizedFinding[] {
    const findings: NormalizedFinding[] = [];
    for (const site of report.site ?? []) {
      for (const alert of site.alerts ?? []) {
        const sev = RISK_SEVERITY[alert.riskcode ?? '0'] ?? 'info';
        const instances = alert.instances ?? [];
        if (instances.length === 0) {
          findings.push(this.toFinding(alert, sev, site['@name'] ?? '', undefined));
          continue;
        }
        for (const inst of instances) findings.push(this.toFinding(alert, sev, site['@name'] ?? '', inst));
      }
    }
    return findings;
  }

  private toFinding(alert: ZapAlert, severity: SeverityLevel, fallbackEndpoint: string, inst?: ZapAlertInstance): NormalizedFinding {
    return {
      ruleId: `zap.${alert.pluginid ?? 'unknown'}`,
      title: alert.name ?? alert.alert ?? 'Hallazgo de ZAP',
      description: stripHtml(alert.desc) ?? 'ZAP reporto una alerta en el objetivo.',
      severity,
      cwe: alert.cweid ? `CWE-${alert.cweid}` : undefined,
      owasp: undefined,
      endpoint: inst?.uri ?? fallbackEndpoint,
      parameter: inst?.param,
      evidence: {
        pluginId: alert.pluginid,
        confidence: alert.confidence,
        riskDesc: alert.riskdesc,
        method: inst?.method,
        // Nunca el attack/evidence completo sin acotar; mismo criterio que los demas motores.
        attack: inst?.attack?.slice(0, 300),
        evidenceText: inst?.evidence?.slice(0, 300),
      },
      remediation: stripHtml(alert.solution),
    };
  }

  /** Lee el reporte JSON escrito por -J; un archivo ausente o invalido cuenta como sin hallazgos. */
  private async readReport(path: string): Promise<ZapReport> {
    try {
      const raw = await readFile(path, 'utf8');
      return JSON.parse(raw) as ZapReport;
    } catch {
      return {};
    }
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
        // zap-baseline.py sale con 1 (hay FAIL) o 2 (hay WARN) en condiciones normales,
        // no solo en error real: nunca se trata como fallo del motor por si solo.
        if (code !== 0 && code !== 1 && code !== 2 && code !== null) {
          this.log.warn(`zap exit=${code}: ${err.slice(0, 300)}`);
        }
        resolve(out.split('\n'));
      });
    });
  }
}

/** Quita etiquetas HTML simples que ZAP incluye en desc/solution (<p>...</p>). */
function stripHtml(s?: string): string | undefined {
  if (!s) return undefined;
  return s.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() || undefined;
}
