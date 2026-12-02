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
      return res(200,
        '<a href="/item?id=1">item</a><a href="/go?next=/home">go</a><a href="/about">a</a>' +
        '<form action="/search"><input name="q"></form>' +
        '<form action="/ping" method="post"><input name="host"></form>' +
        '<form action="/render" method="post"><input name="tpl"></form>' +
        // Como DVWA real: la lectura DEPENDE de que llegue el boton submit, no solo el parametro.
        '<form action="/sqli2#" method="get"><input name="id"><input type="submit" name="Submit" value="Submit"></form>',
        { ...html, 'access-control-allow-origin': req.headers?.origin ?? '' });
    }
    if (u.pathname === '/item') {
      const id = u.searchParams.get('id') ?? '';
      if (id.includes("'")) return res(500, 'You have an error in your SQL syntax near ...');
      return res(200, `<p>Item ${id}</p>`);
    }
    if (u.pathname === '/sqli2') {
      // DVWA real: la consulta solo corre si Submit=Submit llega en la query; sin el,
      // responde la pagina normal aunque id traiga una comilla.
      const id = u.searchParams.get('id') ?? '';
      const submitted = u.searchParams.get('Submit') === 'Submit';
      if (submitted && id.includes("'")) return res(500, 'You have an error in your SQL syntax near ...');
      return res(200, `<p>Item ${id}</p>`);
    }
    if (u.pathname === '/search') return res(200, `<p>Resultados: ${u.searchParams.get('q')}</p>`);
    if (u.pathname === '/go') {
      const n = u.searchParams.get('next') ?? '/';
      return n.startsWith('http') ? res(302, '', { location: n }) : res(200, 'ok');
    }
    if (u.pathname === '/about') return res(200, '<h1>about</h1>');
    if (u.pathname === '/.env') return res(200, 'DB_PASSWORD=hunter2\nAPI_KEY=abc', { 'content-type': 'text/plain' });
    if (u.pathname === '/ping' && req.method === 'POST') {
      // Simula un backend que ejecuta `ping <host>` en un shell real: un "echo <marcador>"
      // metido via ; | o backticks corre de verdad y su salida aparece en la respuesta.
      const p = new URLSearchParams(req.body ?? '');
      const host = p.get('host') ?? '';
      const echoed = /echo (\S+)/.exec(host);
      const shellOut = echoed && /[;|`]/.test(host) ? echoed[1] : `PING ${host} 56 bytes`;
      return res(200, `<pre>${shellOut}</pre>`);
    }
    if (u.pathname === '/render' && req.method === 'POST') {
      // Simula un motor de plantillas vulnerable que evalua {{...}} literalmente.
      const p = new URLSearchParams(req.body ?? '');
      const tpl = p.get('tpl') ?? '';
      const m = /\{\{\s*7\s*\*\s*7\s*\}\}/.exec(tpl);
      return res(200, `<p>${m ? tpl.replace(m[0], '49') : tpl}</p>`);
    }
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

describe('WebAuditEngine postLoginSetup', () => {
  it('reads a fresh token from formUrl, posts it, and keeps the cookie the server sets for the rest of the scan', async () => {
    const log: HttpRequest[] = [];
    // Pagina objetivo que SOLO revela el flag si la cookie 'security' llega como 'low'
    // (simula que, tras el ajuste, el resto del rastreo ya debe ir con esa cookie puesta).
    const http: HttpClient = async (req) => {
      log.push(req);
      const u = new URL(req.url);
      if (u.pathname === '/login.php' && !req.method) {
        return { url: req.url, status: 200, headers: {}, body: '<form action="login.php" method="post"><input name="username"><input type="password" name="password"><input type="hidden" name="user_token" value="tok1"><input type="submit" name="Login" value="Login"></form>' };
      }
      if (u.pathname === '/login.php' && req.method === 'POST') {
        return { url: req.url, status: 302, headers: { location: 'index.php' }, body: '' };
      }
      if (u.pathname === '/index.php') {
        const unlocked = /security=low/.test(req.headers?.cookie ?? '');
        return { url: req.url, status: 200, headers: {}, body: `<p>Welcome <a href="logout.php">Logout</a></p>${unlocked ? '<p>UNLOCKED</p>' : ''}` };
      }
      if (u.pathname === '/security.php' && !req.method) {
        return { url: req.url, status: 200, headers: {}, body: `<input type='hidden' name='user_token' value='sec-tok-1' />` };
      }
      if (u.pathname === '/security.php' && req.method === 'POST') {
        const p = new URLSearchParams(req.body ?? '');
        // DVWA real: el POST siempre responde 302, acierte o no el token; el cambio real
        // solo existe si el servidor fija la cookie, y esta se sigue mandando despues.
        const headers: Record<string, string> = { location: 'security.php' };
        if (p.get('user_token') === 'sec-tok-1') headers['set-cookie'] = `security=${p.get('security')}; path=/`;
        return { url: req.url, status: 302, headers, body: '' };
      }
      return { url: req.url, status: 404, headers: {}, body: '' };
    };
    const saved = PROFILES.medium;
    PROFILES.medium = { ...PROFILES.medium, delayMs: 0, pathListSize: 0 };
    let r: Awaited<ReturnType<WebAuditEngine['run']>>;
    try {
      r = await new WebAuditEngine().run(
        {
          scanId: 's', targetUrl: 'http://x/index.php', policies: [{ allowedHostPatterns: ['x'], allowPrivate: true }],
          timeoutMs: 1000, intensity: 'medium', httpOverride: http,
          loginUrl: 'http://x/login.php', credentials: [{ username: 'admin', password: 'password' }],
          postLoginSetup: { formUrl: 'http://x/security.php', fields: { security: 'low', seclev_submit: 'Submit' }, tokenField: 'user_token' },
        },
        new AbortController().signal,
      );
    } finally {
      PROFILES.medium = saved;
    }
    // El motor pide la pagina de inicio DESPUES del setup: debe llevar la cookie ya puesta.
    expect(r.coverage.status).toBe(200);
    expect(log.some((req) => req.url === 'http://x/security.php' && req.method === 'POST')).toBe(true);
    const indexCalls = log.filter((req) => req.url === 'http://x/index.php');
    expect(indexCalls.some((req) => (req.headers?.cookie ?? '').includes('security=low'))).toBe(true);
  }, 15000);

  it('never breaks the scan if the setup step fails', async () => {
    const http: HttpClient = async (req) => {
      const u = new URL(req.url);
      if (u.pathname === '/login.php' && !req.method) {
        return { url: req.url, status: 200, headers: {}, body: '<form action="login.php" method="post"><input name="username"><input type="password" name="password"></form>' };
      }
      if (u.pathname === '/login.php' && req.method === 'POST') return { url: req.url, status: 302, headers: { location: 'index.php' }, body: '' };
      if (u.pathname === '/index.php') return { url: req.url, status: 200, headers: {}, body: '<p>in</p>' };
      if (u.pathname === '/setup-broken') throw new Error('network error');
      throw new ScopeViolation('host_not_allowed', req.url);
    };
    const r = await new WebAuditEngine().run(
      {
        scanId: 's', targetUrl: 'http://x/index.php', policies: [{ allowedHostPatterns: ['x'], allowPrivate: true }],
        timeoutMs: 1000, intensity: 'low', httpOverride: http,
        loginUrl: 'http://x/login.php', credentials: [{ username: 'a', password: 'b' }],
        postLoginSetup: { formUrl: 'http://x/setup-broken', fields: {} },
      },
      new AbortController().signal,
    );
    const auth = r.coverage.auth as { ok: boolean };
    expect(auth.ok).toBe(true);
  });
});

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

  it('high: finds error-based SQLi, reflected XSS, open redirect, command injection and SSTI over POST forms too', async () => {
    const { rules } = await scan('high');
    expect(rules.list).toEqual(
      expect.arrayContaining(['sqli.error-based', 'xss.reflected', 'redirect.open', 'path.env', 'cmdi.echo-based', 'ssti.arithmetic']),
    );
  });

  it('aggressive covers at least what high covers, allows GET/OPTIONS/TRACE/POST only', async () => {
    const log: HttpRequest[] = [];
    const { rules } = await scan('aggressive', log);
    expect(rules.list).toEqual(
      expect.arrayContaining(['sqli.error-based', 'xss.reflected', 'redirect.open', 'cmdi.echo-based', 'ssti.arithmetic']),
    );
    expect(log.every((q) => ['GET', 'OPTIONS', 'TRACE', 'POST', undefined].includes(q.method))).toBe(true);
  });

  it('respects the request budget', async () => {
    const log: HttpRequest[] = [];
    const saved = PROFILES.medium;
    PROFILES.medium = { ...PROFILES.medium, maxRequests: 5, delayMs: 0 };
    try {
      await new WebAuditEngine().run(
        { scanId: 's', targetUrl: 'https://site.test/', policies, timeoutMs: 1000, intensity: 'medium', httpOverride: fakeSite(log) },
        new AbortController().signal,
      );
      expect(log.length).toBeLessThanOrEqual(5);
    } finally {
      PROFILES.medium = saved;
    }
  });

  it('medium does not probe payloads on POST forms either, only discovers them (coverage)', async () => {
    const { r } = await scan('medium');
    expect(r.coverage.formsFound).toBeGreaterThanOrEqual(3); // search (GET) + ping (POST) + render (POST)
    expect(r.findings.some((f) => f.ruleId === 'cmdi.echo-based' || f.ruleId === 'ssti.arithmetic')).toBe(false);
  });

  it('detects SQLi on a form that only runs its query when the submit button name/value is present (DVWA-real behavior)', async () => {
    const { r } = await scan('high');
    const onSqli2 = r.findings.filter((f) => f.endpoint.includes('/sqli2'));
    expect(onSqli2.some((f) => f.ruleId === 'sqli.error-based')).toBe(true);
    expect(onSqli2.find((f) => f.ruleId === 'sqli.error-based')?.parameter).toBe('id');
    // El boton submit en si nunca debe aparecer como parametro atacado.
    expect(onSqli2.some((f) => f.parameter === 'Submit')).toBe(false);
  });

  it('never flags cmdi/ssti on a parameter that only reflects any text literally (/search)', async () => {
    const { r } = await scan('high');
    const onSearch = r.findings.filter((f) => f.parameter === 'q');
    expect(onSearch.some((f) => f.ruleId === 'cmdi.echo-based' || f.ruleId === 'ssti.arithmetic')).toBe(false);
    // Las dos pruebas verdaderas si deben estar, cada una en su propio parametro vulnerable.
    expect(r.findings.find((f) => f.ruleId === 'cmdi.echo-based')?.parameter).toBe('host');
    expect(r.findings.find((f) => f.ruleId === 'ssti.arithmetic')?.parameter).toBe('tpl');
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
