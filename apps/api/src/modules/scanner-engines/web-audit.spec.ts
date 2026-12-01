import { WebAuditEngine } from './web-audit.engine';
import type { HttpClient, HttpRequest, HttpResult } from './http-client';
import { PROFILES } from './intensity';
import { ScopeViolation } from './pinned-http';

const policies = [{ allowedHostPatterns: ['site.test'], allowPrivate: false }];
const html = { 'content-type': 'text/html' };

/** Sitio falso: /, /item?id=1 (vulnerable a SQLi y XSS), /go?next= (redireccion abierta), /.env expuesto. */
function fakeSite(log: HttpRequest[] = []): HttpClient {
  return async (req) => {
    log.push(req);
    const u = new URL(req.url);
    const res = (status: number, body: string, headers: Record<string, string> = html): HttpResult => ({
      url: req.url, status, headers, body,
    });
    if (u.host !== 'site.test') throw new ScopeViolation('host_not_allowed', req.url);
    if (req.method === 'OPTIONS') return res(200, '', { allow: 'GET, POST, PUT, DELETE' });
    if (req.method === 'TRACE') return res(200, 'TRACE / x-sentinel-probe: trace-check');
    if (u.pathname === '/') {
      return res(200, '<a href="/item?id=1">item</a><a href="/go?next=/home">go</a><a href="/about">a</a><form action="/search"><input name="q"></form>',
        { ...html, 'access-control-allow-origin': req.headers?.origin ?? '' });
    }
    if (u.pathname === '/item') {
      const id = u.searchParams.get('id') ?? '';
      if (id.includes("'")) return res(500, 'You have an error in your SQL syntax near ...');
      return res(200, `<p>Item ${id}</p>`);
    }
    if (u.pathname === '/search') return res(200, `<p>Resultados: ${u.searchParams.get('q')}</p>`);
    if (u.pathname === '/go') {
      const n = u.searchParams.get('next') ?? '/';
      return n.startsWith('http') ? res(302, '', { location: n }) : res(200, 'ok');
    }
    if (u.pathname === '/about') return res(200, '<h1>about</h1>');
    if (u.pathname === '/.env') return res(200, 'DB_PASSWORD=hunter2\nAPI_KEY=abc', { 'content-type': 'text/plain' });
    return res(404, 'nope');
  };
}

async function scan(intensity: 'low' | 'medium' | 'high' | 'aggressive', log: HttpRequest[] = []) {
  const profile = { ...PROFILES[intensity], delayMs: 0 };
  PROFILES[intensity] = profile;
  const r = await new WebAuditEngine().run(
    { scanId: 's', targetUrl: 'https://site.test/', policies, timeoutMs: 1000, intensity, httpOverride: fakeSite(log) },
    new AbortController().signal,
  );
  const ids = r.findings.map((f) => f.ruleId);
  return { rules: Object.assign(new Set(ids), { list: ids }), ids, r };
}

describe('WebAuditEngine intensities', () => {
  const original = JSON.stringify(PROFILES);
  afterAll(() => Object.assign(PROFILES, JSON.parse(original)));

  it('low: only passive header checks, one request', async () => {
    const log: HttpRequest[] = [];
    const { rules } = await scan('low', log);
    expect(log).toHaveLength(1);
    expect(rules.has('passive.csp-missing')).toBe(true);
    expect([...rules].some((x) => x.startsWith('path.') || x.startsWith('sqli') || x.startsWith('xss'))).toBe(false);
  });

  it('medium: crawls, finds exposed .env, risky methods, TRACE and CORS reflection; no payloads', async () => {
    const log: HttpRequest[] = [];
    const { rules, r } = await scan('medium', log);
    expect(rules.list).toEqual(expect.arrayContaining(['path.env', 'methods.risky-allowed', 'methods.trace-enabled', 'cors.reflect-origin']));
    expect(rules.has('sqli.error-based')).toBe(false);
    expect(rules.has('xss.reflected')).toBe(false);
    expect(r.coverage.pagesCrawled).toBeGreaterThan(1);
    expect(log.every((q) => !new URL(q.url).search.includes("'"))).toBe(true);
  });

  it('high: finds error-based SQLi, reflected XSS and open redirect', async () => {
    const { rules } = await scan('high');
    expect(rules.list).toEqual(expect.arrayContaining(['sqli.error-based', 'xss.reflected', 'redirect.open', 'path.env']));
  });

  it('aggressive covers at least what high covers and never sends non-safe methods', async () => {
    const log: HttpRequest[] = [];
    const { rules } = await scan('aggressive', log);
    expect(rules.list).toEqual(expect.arrayContaining(['sqli.error-based', 'xss.reflected', 'redirect.open']));
    expect(log.every((q) => ['GET', 'OPTIONS', 'TRACE', undefined].includes(q.method))).toBe(true);
  });

  it('respects the request budget', async () => {
    const log: HttpRequest[] = [];
    PROFILES.medium = { ...PROFILES.medium, maxRequests: 5, delayMs: 0 };
    await new WebAuditEngine().run(
      { scanId: 's', targetUrl: 'https://site.test/', policies, timeoutMs: 1000, intensity: 'medium', httpOverride: fakeSite(log) },
      new AbortController().signal,
    );
    expect(log.length).toBeLessThanOrEqual(5);
  });

  it('fails when the start url is out of scope', async () => {
    await expect(
      new WebAuditEngine().run(
        { scanId: 's', targetUrl: 'https://other.test/', policies, timeoutMs: 1000, intensity: 'low', httpOverride: fakeSite() },
        new AbortController().signal,
      ),
    ).rejects.toBeInstanceOf(ScopeViolation);
  });
});
