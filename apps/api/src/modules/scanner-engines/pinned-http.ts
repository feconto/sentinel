import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { isIP } from 'node:net';
import { MAX_REDIRECTS, Resolver, ScopePolicy, validateTarget } from '../scope';

export interface PinnedResponse {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  headers: http.IncomingHttpHeaders;
  hops: Array<{ url: string; ip: string; status: number }>;
}

export class ScopeViolation extends Error {
  constructor(public readonly reason: string, public readonly url: string) {
    super(`scope violation: ${reason}`);
  }
}

/** Valida contra las politicas (basta una) y devuelve la IP a usar. */
export async function validateAny(
  url: string,
  policies: ScopePolicy[],
  resolver?: Resolver,
): Promise<{ ip: string } | { reason: string }> {
  let reason = 'host_not_allowed';
  for (const p of policies) {
    const r = await validateTarget(url, p, resolver);
    if (r.ok) return { ip: r.ips[0] };
    reason = r.reason;
  }
  return { reason };
}

export type RawRequester = (url: URL, ip: string, timeoutMs: number, signal: AbortSignal) => Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
}>;

/** GET con la IP fijada (contra DNS rebinding). Lee y descarta como maximo 1 MB del cuerpo. */
export const pinnedRequest: RawRequester = (url, ip, timeoutMs, signal) =>
  new Promise((resolve, reject) => {
    const family = isIP(ip) === 6 ? 6 : 4;
    const lookup: LookupFunction = (_host, opts, cb) => {
      if ((opts as { all?: boolean }).all) (cb as unknown as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address: ip, family }]);
      else cb(null, ip, family);
    };
    const mod = url.protocol === 'https:' ? https : http;
    const req = mod.request(
      url,
      {
        method: 'GET',
        lookup,
        agent: false,
        timeout: timeoutMs,
        signal,
        headers: { 'user-agent': 'SENTINEL-AI-passive/0.1 (+authorized assessment)', accept: 'text/html,*/*' },
        ...(url.protocol === 'https:' ? { servername: url.hostname } : {}),
      },
      (res) => {
        let read = 0;
        res.on('data', (chunk: Buffer) => {
          read += chunk.length;
          if (read > 1_048_576) res.destroy();
        });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
        res.on('close', () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
        res.on('error', reject);
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });

/** Sigue redirecciones a mano, revalidando el alcance en cada salto. */
export async function fetchWithinScope(
  startUrl: string,
  policies: ScopePolicy[],
  opts: { timeoutMs: number; signal: AbortSignal; resolver?: Resolver; requester?: RawRequester },
): Promise<PinnedResponse> {
  const requester = opts.requester ?? pinnedRequest;
  const hops: PinnedResponse['hops'] = [];
  let current = startUrl;
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const v = await validateAny(current, policies, opts.resolver);
    if ('reason' in v) throw new ScopeViolation(v.reason, current);
    const res = await requester(new URL(current), v.ip, opts.timeoutMs, opts.signal);
    hops.push({ url: current, ip: v.ip, status: res.status });
    const loc = res.headers.location;
    if (res.status >= 300 && res.status < 400 && loc) {
      current = new URL(loc, current).toString();
      continue;
    }
    return { requestedUrl: startUrl, finalUrl: current, status: res.status, headers: res.headers, hops };
  }
  throw new ScopeViolation('too_many_redirects', current);
}
