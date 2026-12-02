import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { isIP } from 'node:net';
import { Resolver, ScopePolicy } from '../scope';
import { ScopeViolation, validateAny } from './pinned-http';

export interface HttpRequest {
  url: string;
  method?: 'GET' | 'HEAD' | 'OPTIONS' | 'TRACE' | 'POST';
  headers?: Record<string, string>;
  /** Solo con method POST. form-urlencoded. */
  body?: string;
}
export interface HttpResult {
  url: string;
  status: number;
  headers: http.IncomingHttpHeaders;
  /** Hasta 512 KB, como texto. */
  body: string;
}
/** Cliente HTTP usado por los modulos. Siempre valida el alcance; nunca sigue redirecciones solo. */
export type HttpClient = (req: HttpRequest) => Promise<HttpResult>;

const MAX_BODY = 512 * 1024;

export interface ClientOptions {
  policies: ScopePolicy[];
  timeoutMs: number;
  signal: AbortSignal;
  resolver?: Resolver;
  /** Para pruebas. */
  transport?: (url: URL, ip: string, req: HttpRequest, timeoutMs: number, signal: AbortSignal) => Promise<Omit<HttpResult, 'url'>>;
}

const realTransport: NonNullable<ClientOptions['transport']> = (url, ip, req, timeoutMs, signal) =>
  new Promise((resolve, reject) => {
    const family = isIP(ip) === 6 ? 6 : 4;
    const lookup: LookupFunction = (_h, opts, cb) => {
      if ((opts as { all?: boolean }).all) (cb as unknown as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address: ip, family }]);
      else cb(null, ip, family);
    };
    const mod = url.protocol === 'https:' ? https : http;
    const bodyBuf = req.body ? Buffer.from(req.body, 'utf8') : undefined;
    const r = mod.request(
      url,
      {
        method: req.method ?? 'GET', lookup, agent: false, timeout: timeoutMs, signal,
        headers: {
          'user-agent': 'SENTINEL-AI/0.1 (authorized assessment)', accept: '*/*', connection: 'close',
          ...(bodyBuf ? { 'content-type': 'application/x-www-form-urlencoded', 'content-length': String(bodyBuf.length) } : {}),
          ...req.headers,
        },
        ...(url.protocol === 'https:' ? { servername: url.hostname } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
        };
        res.on('data', (c: Buffer) => {
          if (size < MAX_BODY) chunks.push(c);
          size += c.length;
          if (size > MAX_BODY) res.destroy();
        });
        res.on('end', finish);
        res.on('close', finish);
        res.on('error', reject);
      },
    );
    r.on('timeout', () => r.destroy(new Error('timeout')));
    r.on('error', reject);
    r.end(bodyBuf);
  });

export function createClient(o: ClientOptions): HttpClient & { count: () => number } {
  let n = 0;
  const transport = o.transport ?? realTransport;
  const fn = async (req: HttpRequest): Promise<HttpResult> => {
    const v = await validateAny(req.url, o.policies, o.resolver);
    if ('reason' in v) throw new ScopeViolation(v.reason, req.url);
    n += 1;
    // El fragmento ('#...') nunca forma parte de una peticion HTTP real: un navegador lo
    // recorta antes de mandar, pero node:http lo manda tal cual si viene en la URL, lo que
    // contamina la query que el servidor ve (p. ej. "?id=1#" en vez de "?id=1").
    const clean = new URL(req.url);
    clean.hash = '';
    const r = await transport(clean, v.ip, req, o.timeoutMs, o.signal);
    return { url: req.url, ...r };
  };
  return Object.assign(fn, { count: () => n });
}
