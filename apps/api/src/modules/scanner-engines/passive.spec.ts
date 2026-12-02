import { analyzePassive } from './passive-rules';
import { fetchWithinScope, RawRequester, ScopeViolation } from './pinned-http';
import { fingerprintOf } from '../scans/scans.service';

const policy = [{ allowedHostPatterns: ['app.example.com'], allowPrivate: false }];
const dns: Record<string, string[]> = {
  'app.example.com': ['93.184.216.34'],
  'evil.example.net': ['93.184.216.35'],
  'rebind.example.com': ['10.0.0.7'],
};
const resolver = async (h: string) => dns[h] ?? Promise.reject(new Error('ENOTFOUND'));
const signal = new AbortController().signal;

describe('analyzePassive', () => {
  it('flags missing headers on a bare https response', () => {
    const ids = analyzePassive({
      requestedUrl: 'https://app.example.com/', finalUrl: 'https://app.example.com/', status: 200, headers: {},
    }).map((f) => f.ruleId);
    expect(ids).toEqual(
      expect.arrayContaining([
        'passive.hsts-missing', 'passive.csp-missing', 'passive.xcto-missing', 'passive.clickjacking', 'passive.referrer-policy-missing',
      ]),
    );
  });

  it('reports nothing for a hardened response', () => {
    const f = analyzePassive({
      requestedUrl: 'https://app.example.com/', finalUrl: 'https://app.example.com/', status: 200,
      headers: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'; frame-ancestors 'self'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        server: 'nginx',
        'set-cookie': ['sid=abc; Secure; HttpOnly; SameSite=Lax'],
      },
    });
    expect(f).toEqual([]);
  });

  it('flags http without redirect, version disclosure and weak cookies, never storing cookie values', () => {
    const f = analyzePassive({
      requestedUrl: 'http://app.example.com/', finalUrl: 'http://app.example.com/', status: 200,
      headers: { server: 'Apache/2.4.49', 'x-powered-by': 'PHP/7.4', 'set-cookie': 'PHPSESSID=SECRETVALUE123; path=/' },
    });
    const ids = f.map((x) => x.ruleId);
    expect(ids).toEqual(expect.arrayContaining([
      'passive.http-no-https-redirect', 'passive.server-version-disclosure', 'passive.x-powered-by',
      'passive.cookie-no-httponly', 'passive.cookie-no-samesite',
    ]));
    expect(ids).not.toContain('passive.cookie-no-secure'); // solo aplica en https
    expect(JSON.stringify(f)).not.toContain('SECRETVALUE123');
  });
});

describe('fetchWithinScope', () => {
  it('pins the validated IP and follows in-scope redirects', async () => {
    const calls: Array<[string, string]> = [];
    const req: RawRequester = async (u, ip) => {
      calls.push([u.toString(), ip]);
      return u.pathname === '/' ? { status: 302, headers: { location: '/home' } } : { status: 200, headers: {} };
    };
    const r = await fetchWithinScope('https://app.example.com/', policy, { timeoutMs: 1000, signal, resolver, requester: req });
    expect(r.finalUrl).toBe('https://app.example.com/home');
    expect(calls).toEqual([
      ['https://app.example.com/', '93.184.216.34'],
      ['https://app.example.com/home', '93.184.216.34'],
    ]);
  });

  it('stops on a redirect out of scope before connecting', async () => {
    const calls: string[] = [];
    const req: RawRequester = async (u) => {
      calls.push(u.host);
      return { status: 301, headers: { location: 'https://evil.example.net/' } };
    };
    await expect(fetchWithinScope('https://app.example.com/', policy, { timeoutMs: 1000, signal, resolver, requester: req }))
      .rejects.toBeInstanceOf(ScopeViolation);
    expect(calls).toEqual(['app.example.com']);
  });

  it('stops on a redirect to a private address', async () => {
    const pol = [{ allowedHostPatterns: ['*.example.com'], allowPrivate: false }];
    const req: RawRequester = async () => ({ status: 302, headers: { location: 'https://rebind.example.com/' } });
    await expect(fetchWithinScope('https://app.example.com/', pol, { timeoutMs: 1000, signal, resolver, requester: req }))
      .rejects.toThrow('private_address');
  });

  it('limits redirect loops', async () => {
    const req: RawRequester = async () => ({ status: 302, headers: { location: '/' } });
    await expect(fetchWithinScope('https://app.example.com/', policy, { timeoutMs: 1000, signal, resolver, requester: req }))
      .rejects.toThrow('too_many_redirects');
  });
});

describe('crawl probeTargets', () => {
  it('turns GET query links and POST forms into probe targets, deduped by action+field set', async () => {
    const wm = await import('./web-modules');
    const pages: Record<string, string> = {
      'http://x/': '<a href="/x?a=1">a</a><form action="/f" method="post"><input name="n1"><input name="n2"></form>',
    };
    const calls: string[] = [];
    const http = async (req: { url: string; method?: string }) => {
      calls.push(`${req.method ?? 'GET'} ${req.url}`);
      const body = pages[req.url] ?? '';
      return { url: req.url, status: body ? 200 : 404, headers: { 'content-type': 'text/html' }, body };
    };
    const env = {
      http, profile: { maxPages: 10, maxDepth: 1 } as never, start: new URL('http://x/'),
      signal: new AbortController().signal, findings: [], aggressive: false,
      coverage: { pages: [], forms: 0, paramsTested: 0, skippedOutOfScope: 0, moduleErrors: {} },
    };
    const st = await wm.crawl(env as never);
    expect(st.probeTargets).toEqual(
      expect.arrayContaining([
        { action: 'http://x/x', method: 'get', params: { a: '1' } },
        { action: 'http://x/f', method: 'post', params: { n1: 'test', n2: 'test' } },
      ]),
    );
  });
});

describe('fingerprintOf', () => {
  const base = { title: 't', description: 'd', severity: 'low' as const, evidence: {} };
  it('is stable and distinguishes endpoint and parameter', () => {
    const a = fingerprintOf('e', 'asset', { ...base, ruleId: 'r', endpoint: 'https://a.com/x' });
    expect(fingerprintOf('e', 'asset', { ...base, ruleId: 'r', endpoint: 'https://A.com/x' })).toBe(a);
    expect(fingerprintOf('e', 'asset', { ...base, ruleId: 'r', endpoint: 'https://a.com/y' })).not.toBe(a);
    expect(fingerprintOf('e', 'asset', { ...base, ruleId: 'r', endpoint: 'https://a.com/x', parameter: 'sid' })).not.toBe(a);
  });
});
