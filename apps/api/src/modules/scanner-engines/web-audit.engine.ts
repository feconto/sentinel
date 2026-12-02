import { Injectable, Logger } from '@nestjs/common';
import { attemptLogin, Credential } from './auth-login';
import { createClient, HttpClient } from './http-client';
import { Intensity, PROFILES } from './intensity';
import { analyzePassive } from './passive-rules';
import { ScopeViolation } from './pinned-http';
import { EngineResult, ScanContext } from './scanner-engine';
import {
  BudgetExceeded, budgeted, checkPageContent, cors, crawl, CrawlState, Env, httpMethods, parameterProbes, sensitivePaths,
} from './web-modules';

export interface AuditContext extends ScanContext {
  intensity: Intensity;
  /** URL de la pagina de login. Si se omite, se intenta con la pagina de inicio. */
  loginUrl?: string;
  credentials?: Credential[];
  /** Para pruebas: reemplaza el cliente real. */
  httpOverride?: HttpClient;
}

export interface AuthCoverage {
  attempted: boolean;
  ok: boolean;
  username?: string;
  reason?: string;
}

/** Motor propio: orquesta los modulos activos segun la intensidad elegida. */
@Injectable()
export class WebAuditEngine {
  private readonly log = new Logger('WebAuditEngine');
  readonly id = 'sentinel-web-audit';
  readonly version = '0.3.0';

  async run(ctx: AuditContext, signal: AbortSignal): Promise<EngineResult> {
    const profile = PROFILES[ctx.intensity];
    const raw =
      ctx.httpOverride ??
      createClient({ policies: ctx.policies, timeoutMs: Math.min(ctx.timeoutMs, profile.requestTimeoutMs), signal });
    let http = budgeted(raw, profile, signal);
    const start = new URL(ctx.targetUrl);

    let authCoverage: AuthCoverage = { attempted: false, ok: false };
    if (ctx.credentials?.length) {
      authCoverage.attempted = true;
      const loginUrl = ctx.loginUrl ?? start.toString();
      try {
        const attempt = await attemptLogin(http, loginUrl, ctx.credentials, start.toString());
        authCoverage = { attempted: true, ok: attempt.ok, username: attempt.username || undefined, reason: attempt.reason };
        if (attempt.ok && attempt.jar) {
          const jar = attempt.jar;
          const authed = http;
          http = (req) => authed({ ...req, headers: jar.apply(req.headers) });
          this.log.log(`scan ${ctx.scanId}: logged in as ${attempt.username}`);
        } else {
          this.log.warn(`scan ${ctx.scanId}: login failed (${attempt.reason})`);
        }
      } catch (e) {
        if (e instanceof ScopeViolation) throw e;
        authCoverage.reason = `login_error: ${(e as Error).message.slice(0, 120)}`;
      }
    }
    const env: Env = {
      http, profile, start, signal, findings: [], aggressive: ctx.intensity === 'aggressive',
      coverage: { pages: [], forms: 0, paramsTested: 0, skippedOutOfScope: 0, moduleErrors: {} },
    };
    const mods = new Set(profile.modules);

    // 1) Pagina de inicio: debe estar en alcance, si no el escaneo falla.
    const first = await http({ url: start.toString() });
    for (const f of analyzePassive({ requestedUrl: start.toString(), finalUrl: start.toString(), status: first.status, headers: first.headers })) {
      env.findings.push(f);
    }
    const run = async (name: string, fn: () => Promise<void>) => {
      if (signal.aborted) return;
      try {
        await fn();
      } catch (e) {
        if (e instanceof BudgetExceeded) {
          env.coverage.moduleErrors[name] = `stopped: ${e.message}`;
          return;
        }
        if (e instanceof ScopeViolation) throw e;
        env.coverage.moduleErrors[name] = (e as Error).message.slice(0, 120);
      }
    };

    let state: CrawlState = { pages: new Map([[start.toString(), first]]), forms: [], probeTargets: [] };
    if (mods.has('crawler')) {
      await run('crawler', async () => {
        state = await crawl(env);
      });
    }
    if (mods.has('directory-listing') || mods.has('error-disclosure')) checkPageContent(env, state.pages);
    if (mods.has('sensitive-paths')) await run('sensitive-paths', () => sensitivePaths(env));
    if (mods.has('http-methods')) await run('http-methods', () => httpMethods(env));
    if (mods.has('cors')) await run('cors', () => cors(env));
    if (
      mods.has('reflected-xss') || mods.has('sql-injection-error') || mods.has('open-redirect') ||
      mods.has('command-injection') || mods.has('ssti')
    ) {
      await run('parameter-probes', () => parameterProbes(env, state));
    }

    return {
      engine: this.id,
      version: this.version,
      findings: env.findings,
      coverage: {
        intensity: ctx.intensity,
        auth: authCoverage,
        modules: profile.modules,
        requests: 'count' in raw ? (raw as { count: () => number }).count() : undefined,
        pagesCrawled: env.coverage.pages.length,
        pages: env.coverage.pages.slice(0, 200),
        formsFound: env.coverage.forms,
        paramsTested: env.coverage.paramsTested,
        skippedOutOfScope: env.coverage.skippedOutOfScope,
        moduleErrors: env.coverage.moduleErrors,
        status: first.status,
        limits: 'GET/HEAD/OPTIONS/TRACE y formularios POST con campos simples. Contenido generado por JavaScript y subida de archivos no se prueban.',
      },
    };
  }
}
