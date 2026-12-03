import { createHash } from 'node:crypto';
import {
  ConflictException,
  Injectable,
  Logger,
  NotFoundException,
  OnApplicationShutdown,
  UnprocessableEntityException,
} from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../infra/prisma/prisma.service';
import { Page } from '../../common/pagination';
import { AuditSink } from '../audit/audit.service';
import type { AccessClaims } from '../auth/token.service';
import { ProjectsService } from '../projects/projects.service';
import { parseCredentials } from '../scanner-engines/auth-login';
import { INTENSITIES, Intensity, isIntensity, PROFILES } from '../scanner-engines/intensity';
import { WebAuditEngine } from '../scanner-engines/web-audit.engine';
import { NucleiEngine } from '../scanner-engines/nuclei.engine';
import { DalfoxEngine } from '../scanner-engines/dalfox.engine';
import { SqlmapEngine } from '../scanner-engines/sqlmap.engine';
import { ZapEngine } from '../scanner-engines/zap.engine';
import { ScopeViolation } from '../scanner-engines/pinned-http';
import { EngineResult, NormalizedFinding } from '../scanner-engines/scanner-engine';

/** Motores de terceros: sus hallazgos nunca entran como 'detected' sin pasar por revision. */
const THIRD_PARTY_ENGINES = new Set(['nuclei', 'dalfox', 'sqlmap']);

const MAX_CONCURRENT = 2;
/** Credenciales en vuelo por escaneo, solo en memoria. Se borran al terminar. */
const PENDING_CREDENTIALS = new Map<string, { loginUrl?: string; credentials: ReturnType<typeof parseCredentials> }>();

export function fingerprintOf(engine: string, assetId: string, f: NormalizedFinding): string {
  const ep = new URL(f.endpoint);
  const key = [engine, f.ruleId, assetId, `${ep.host}${ep.pathname}`.toLowerCase(), f.parameter ?? ''].join('|');
  return createHash('sha256').update(key).digest('hex');
}

interface Ctx {
  user: AccessClaims;
  ip?: string;
}

/**
 * MVP: ejecuta en el mismo proceso de la API, con un tope de concurrencia.
 * Siguiente paso (Fase 3): mover a BullMQ + sentinel-worker sin cambiar este contrato.
 */
@Injectable()
export class ScansService implements OnApplicationShutdown {
  private readonly log = new Logger('Scans');
  private running = 0;
  private readonly controllers = new Map<string, AbortController>();

  constructor(
    private readonly db: PrismaService,
    private readonly projects: ProjectsService,
    private readonly audit: AuditSink,
    private readonly engine: WebAuditEngine,
    private readonly nuclei: NucleiEngine,
    private readonly dalfox: DalfoxEngine,
    private readonly sqlmap: SqlmapEngine,
    // ZAP: inyectado pero NO conectado al loop de ejecucion todavia. El Dockerfile
    // no incluye el binario zap-baseline.py/zap-full-scan.py (JVM, 1-2 GB al arrancar,
    // pendiente de build y verificacion real contra DVWA). Agregarlo al loop de abajo
    // sin eso rompe scans reales con "binario no encontrado" en cada corrida.
    private readonly zap: ZapEngine,
  ) {}

  async start(ctx: Ctx, projectId: string, url: string, profile: string, loginUrl?: string, credentialsText?: string) {
    const intensity = (profile === 'passive' ? 'low' : profile);
    if (!isIntensity(intensity)) {
      throw new UnprocessableEntityException({ code: 'invalid_intensity', message: `intensity must be one of ${INTENSITIES.join(', ')}` });
    }
    if (this.running >= MAX_CONCURRENT) {
      throw new UnprocessableEntityException({ code: 'busy', message: 'too many scans running, try again later' });
    }
    // Registra el activo si es nuevo: pasa por el validador de alcance completo.
    let asset;
    try {
      asset = await this.projects.addAsset(ctx, projectId, { baseUrl: url });
    } catch (e) {
      if (!(e instanceof ConflictException)) throw e;
      const u = new URL(url);
      const baseUrl = `${u.protocol}//${u.host}${u.pathname}`.toLowerCase();
      asset = await this.db.projectAsset.findFirstOrThrow({ where: { projectId, baseUrl } });
    }

    const scan = await this.db.scan.create({
      data: {
        projectId,
        assetId: asset.id,
        profile: intensity,
        requestedById: ctx.user.sub,
        engines: [
          { id: this.engine.id, version: this.engine.version, intensity },
          { id: this.nuclei.id, version: this.nuclei.version, intensity },
          { id: this.dalfox.id, version: this.dalfox.version, intensity },
          { id: this.sqlmap.id, version: this.sqlmap.version, intensity },
          // ZAP se REGISTRA en el metadata del scan (visible en "Engine Management")
          // pero no se ejecuta: ver nota en el constructor.
        ],
      },
    });
    const credentials = credentialsText ? parseCredentials(credentialsText) : [];
    if (credentials.length) PENDING_CREDENTIALS.set(scan.id, { loginUrl, credentials });
    await this.audit.record({
      actorId: ctx.user.sub, action: 'scan.create', entity: 'scan', entityId: scan.id, ip: ctx.ip,
      // Nunca el contenido de las credenciales: solo si se intento usar login y cuantas.
      metadata: { projectId, assetId: asset.id, intensity, loginAttempted: credentials.length > 0, credentialCount: credentials.length },
    });
    this.running += 1;
    setImmediate(() => {
      void this.execute(scan.id, projectId, asset.id, asset.baseUrl, intensity).finally(() => {
        this.running -= 1;
      });
    });
    return scan;
  }

  private async execute(scanId: string, projectId: string, assetId: string, targetUrl: string, intensity: Intensity): Promise<void> {
    const ac = new AbortController();
    this.controllers.set(scanId, ac);
    const timer = setTimeout(() => ac.abort(), PROFILES[intensity].totalTimeoutMs);
    try {
      await this.db.scan.update({ where: { id: scanId }, data: { status: 'running', startedAt: new Date() } });
      const project = await this.db.project.findUniqueOrThrow({ where: { id: projectId }, include: { scopes: true } });
      if (project.status !== 'active' || project.deletedAt) throw new Error('project is not active');
      const excluded = Array.isArray(project.excludedPaths) ? (project.excludedPaths as string[]) : [];
      const policies = project.scopes.map((s) => ({
        allowedHostPatterns: [s.hostPattern], allowPrivate: s.allowPrivate, excludedPaths: excluded,
      }));

      const pending = PENDING_CREDENTIALS.get(scanId);
      const webResult = await this.engine.run(
        {
          scanId, targetUrl, policies, timeoutMs: PROFILES[intensity].requestTimeoutMs, intensity,
          loginUrl: pending?.loginUrl, credentials: pending?.credentials,
          postLoginSetup: this.labPostLoginSetup(targetUrl, pending?.loginUrl),
        },
        ac.signal,
      );

      // Motores de terceros: corren despues del propio, en secuencia (no en paralelo,
      // para no saturar el objetivo del laboratorio con varios clientes a la vez). Un
      // fallo de un motor de terceros (binario ausente, timeout) no debe tumbar el scan
      // completo: se registra y se sigue con los demas resultados.
      const thirdPartyResults: EngineResult[] = [];
      for (const [name, run] of [
        ['nuclei', () => this.nuclei.run({ scanId, targetUrl, policies, timeoutMs: PROFILES[intensity].requestTimeoutMs, intensity }, ac.signal)],
        ['dalfox', () => this.dalfox.run({ scanId, targetUrl, policies, timeoutMs: PROFILES[intensity].requestTimeoutMs, intensity }, ac.signal)],
        ['sqlmap', () => this.sqlmap.run({ scanId, targetUrl, policies, timeoutMs: PROFILES[intensity].requestTimeoutMs, intensity }, ac.signal)],
      ] as const) {
        try {
          thirdPartyResults.push(await run());
        } catch (e) {
          if (e instanceof ScopeViolation) throw e;
          if (ac.signal.aborted) throw e;
          this.log.warn(`scan ${scanId}: motor de terceros '${name}' fallo: ${safeError(e)}`);
        }
      }

      const allResults = [webResult, ...thirdPartyResults];
      const rows = new Map<string, Prisma.FindingCreateManyInput>();
      for (const result of allResults) {
        const isThirdParty = THIRD_PARTY_ENGINES.has(result.engine);
        for (const f of result.findings) {
          const fp = fingerprintOf(result.engine, assetId, f);
          rows.set(fp, {
            scanId, assetId, fingerprint: fp, engine: result.engine, ruleId: f.ruleId, title: f.title,
            description: f.description, severity: f.severity, cwe: f.cwe ?? null, owasp: f.owasp ?? null,
            endpoint: f.endpoint, parameter: f.parameter ?? null, evidence: f.evidence as Prisma.InputJsonValue,
            remediation: f.remediation ?? null,
            // Un motor de terceros puede dar falsos positivos: nunca entra como 'detected'
            // a secas, siempre pide verificacion humana antes de confirmarse.
            ...(isThirdParty ? { status: 'needs_verification' as const } : {}),
          });
        }
      }
      await this.db.finding.createMany({ data: [...rows.values()], skipDuplicates: true });
      const bySeverity: Record<string, number> = {};
      for (const r of rows.values()) bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + 1;
      await this.db.scan.update({
        where: { id: scanId },
        data: {
          status: 'completed', finishedAt: new Date(),
          summary: {
            total: rows.size, bySeverity,
            coverage: Object.fromEntries(allResults.map((r) => [r.engine, r.coverage])),
            enginesRan: allResults.map((r) => r.engine),
          } as Prisma.InputJsonValue,
        },
      });
    } catch (e) {
      const msg = e instanceof ScopeViolation ? `scope violation: ${e.reason}` : ac.signal.aborted ? 'timeout' : safeError(e);
      this.log.warn(`scan ${scanId} failed: ${msg}`);
      await this.db.scan.update({ where: { id: scanId }, data: { status: 'failed', finishedAt: new Date(), error: msg } });
    } finally {
      clearTimeout(timer);
      this.controllers.delete(scanId);
      PENDING_CREDENTIALS.delete(scanId);
    }
  }

  /**
   * Solo para el laboratorio DVWA (variable de entorno LAB_DVWA_HOST), nunca para un objetivo
   * real: DVWA guarda su nivel de seguridad por sesion, no por cuenta, asi que cada login
   * nuevo del escaner lo reinicia a "impossible" y nunca encontraria nada. Fuera de ese
   * laboratorio esto no hace nada.
   */
  private labPostLoginSetup(targetUrl: string, loginUrl?: string) {
    const labHost = process.env.LAB_DVWA_HOST;
    if (!labHost || !loginUrl) return undefined;
    const u = new URL(targetUrl);
    if (u.host !== labHost) return undefined;
    return {
      formUrl: `${u.protocol}//${u.host}/security.php`,
      fields: { security: 'low', seclev_submit: 'Submit' },
      tokenField: 'user_token',
    };
  }

  /**
   * Estado de disponibilidad de motores para la futura pantalla "Engine Management"
   * (Master Engineering Directive, seccion 11). ZAP aparece como registrado pero no
   * ejecutable hasta que el Dockerfile tenga el binario y se verifique en vivo.
   */
  engineStatus() {
    return [
      { id: this.engine.id, version: this.engine.version, enabled: true },
      { id: this.nuclei.id, version: this.nuclei.version, enabled: true },
      { id: this.dalfox.id, version: this.dalfox.version, enabled: true },
      { id: this.sqlmap.id, version: this.sqlmap.version, enabled: true },
      { id: this.zap.id, version: this.zap.version, enabled: false, reason: 'binario no incluido en el build todavia' },
    ];
  }

  async list(ctx: Ctx, projectId: string, page: number, pageSize: number): Promise<Page<unknown>> {
    await this.projects.get(ctx, projectId);
    const where = { projectId };
    const [items, total] = await this.db.$transaction([
      this.db.scan.findMany({
        where, skip: (page - 1) * pageSize, take: pageSize, orderBy: { createdAt: 'desc' },
        include: { asset: { select: { baseUrl: true } } },
      }),
      this.db.scan.count({ where }),
    ]);
    return { items, total, page, pageSize };
  }

  async get(ctx: Ctx, scanId: string) {
    const scan = await this.db.scan.findFirst({
      where: { id: scanId, project: { organizationId: ctx.user.org, deletedAt: null } },
      include: { asset: { select: { baseUrl: true } }, project: { select: { id: true, name: true } } },
    });
    if (!scan) throw new NotFoundException('scan not found');
    return scan;
  }

  async findings(ctx: Ctx, scanId: string, page: number, pageSize: number) {
    await this.get(ctx, scanId);
    const where = { scanId };
    const [items, total] = await this.db.$transaction([
      this.db.finding.findMany({ where, skip: (page - 1) * pageSize, take: pageSize, orderBy: [{ severity: 'desc' }, { ruleId: 'asc' }] }),
      this.db.finding.count({ where }),
    ]);
    return { items, total, page, pageSize };
  }

  /** Hallazgos de TODA la organizacion (vista Vulnerabilities), con filtros opcionales. */
  async allFindings(
    ctx: Ctx,
    page: number,
    pageSize: number,
    filter: { severity?: string; status?: string; projectId?: string },
  ) {
    const where: Prisma.FindingWhereInput = {
      scan: { project: { organizationId: ctx.user.org, deletedAt: null, ...(filter.projectId ? { id: filter.projectId } : {}) } },
      ...(filter.severity ? { severity: filter.severity as Prisma.FindingWhereInput['severity'] } : {}),
      ...(filter.status ? { status: filter.status as Prisma.FindingWhereInput['status'] } : {}),
    };
    const [items, total] = await this.db.$transaction([
      this.db.finding.findMany({
        where, skip: (page - 1) * pageSize, take: pageSize, orderBy: [{ severity: 'desc' }, { createdAt: 'desc' }],
        include: { asset: { select: { baseUrl: true } }, scan: { select: { id: true, projectId: true, project: { select: { name: true } } } } },
      }),
      this.db.finding.count({ where }),
    ]);
    return { items, total, page, pageSize };
  }

  /** Cambia el estado de un hallazgo. La IA nunca llama esto con 'confirmed' sin evidencia humana. */
  async setFindingStatus(ctx: Ctx, findingId: string, status: string) {
    const f = await this.db.finding.findFirst({
      where: { id: findingId, scan: { project: { organizationId: ctx.user.org, deletedAt: null } } },
    });
    if (!f) throw new NotFoundException('finding not found');
    const updated = await this.db.finding.update({
      where: { id: findingId },
      data: { status: status as 'detected' | 'needs_verification' | 'confirmed' | 'false_positive' | 'accepted_risk' | 'fixed' | 'reopened' },
    });
    await this.audit.record({
      actorId: ctx.user.sub, action: 'finding.status', entity: 'finding', entityId: findingId, ip: ctx.ip,
      metadata: { from: f.status, to: status },
    });
    return updated;
  }

  onApplicationShutdown(): void {
    for (const ac of this.controllers.values()) ac.abort();
  }
}

/** Mensaje corto sin detalles internos. */
function safeError(e: unknown): string {
  const code = (e as { code?: string })?.code;
  if (code) return `network error: ${code}`;
  const m = (e as Error)?.message ?? 'unknown error';
  return m.slice(0, 200);
}
