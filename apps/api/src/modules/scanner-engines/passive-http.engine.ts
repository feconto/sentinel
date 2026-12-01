import { Injectable } from '@nestjs/common';
import { analyzePassive } from './passive-rules';
import { fetchWithinScope } from './pinned-http';
import { EngineResult, ScanContext, ScannerEngine } from './scanner-engine';

/** Motor propio, pasivo: un GET (mas redirecciones validadas) y analisis de cabeceras. */
@Injectable()
export class PassiveHttpEngine implements ScannerEngine {
  readonly id = 'sentinel-passive';
  readonly version = '0.1.0';

  async run(ctx: ScanContext, signal: AbortSignal): Promise<EngineResult> {
    const res = await fetchWithinScope(ctx.targetUrl, ctx.policies, { timeoutMs: ctx.timeoutMs, signal });
    return {
      engine: this.id,
      version: this.version,
      findings: analyzePassive(res),
      coverage: { finalUrl: res.finalUrl, status: res.status, hops: res.hops.map((h) => ({ url: h.url, status: h.status })) },
    };
  }
}
