#!/usr/bin/env node
// Script de verificacion manual: inicia sesion en DVWA, fija nivel de seguridad bajo,
// y corre Dalfox con el cookie jar resultante. Solo para pruebas de este motor, no
// forma parte del codigo de produccion de SENTINEL.
const http = require('node:http');
const { spawnSync } = require('node:child_process');

const host = process.argv[2] || 'dvwa-lab-dvwa-1';

function request(path, { method = 'GET', body, cookie } = {}) {
  return new Promise((resolve, reject) => {
    const data = body ? new URLSearchParams(body).toString() : undefined;
    const req = http.request(
      { host, port: 80, path, method, headers: {
        ...(cookie ? { Cookie: cookie } : {}),
        ...(data ? { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(data) } : {}),
      } },
      (res) => {
        let body = '';
        res.on('data', (d) => (body += d));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      },
    );
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

function extractToken(html) {
  const m = /user_token['"]?\s+value=['"]([^'"]+)['"]/.exec(html);
  return m ? m[1] : null;
}

/** Acumula TODAS las cookies vistas: DVWA manda "security=low" aparte de PHPSESSID,
 * y el motor propio de SENTINEL (web-audit.engine.ts) ya absorbe ambas por esta misma
 * razon al fijar el nivel de seguridad del laboratorio. */
function mergeCookies(existingCookie, res) {
  const jar = new Map();
  for (const part of (existingCookie || '').split(';')) {
    const [k, v] = part.trim().split('=');
    if (k) jar.set(k, v);
  }
  for (const raw of res.headers['set-cookie'] || []) {
    const [k, v] = raw.split(';')[0].trim().split('=');
    if (k) jar.set(k, v);
  }
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

(async () => {
  const page1 = await request('/login.php');
  const token1 = extractToken(page1.body);
  let cookie = mergeCookies('', page1);
  console.log('login page cookie:', cookie, 'token:', token1);

  const login = await request('/login.php', { method: 'POST', cookie, body: { username: 'admin', password: 'password', Login: 'Login', user_token: token1 } });
  console.log('login_status=', login.status);
  const cookieAfterLogin = mergeCookies(cookie, login);
  console.log('cookie after login:', cookieAfterLogin);

  const secPage = await request('/security.php', { cookie: cookieAfterLogin });
  const secToken = extractToken(secPage.body);
  const cookieAfterSecGet = mergeCookies(cookieAfterLogin, secPage);
  console.log('security page status=', secPage.status, 'token:', secToken, 'cookie now:', cookieAfterSecGet);

  const setSec = await request('/security.php', { method: 'POST', cookie: cookieAfterSecGet, body: { security: 'low', seclev_submit: 'Submit', user_token: secToken } });
  const finalCookie = mergeCookies(cookieAfterSecGet, setSec);
  console.log('setsec_status=', setSec.status, 'location=', setSec.headers.location, 'final cookie:', finalCookie);

  const afterSec = await request('/security.php', { cookie: finalCookie });
  const curLevel = /currently: <em>([^<]+)<\/em>/.exec(afterSec.body);
  console.log('nivel tras el POST (releyendo security.php):', curLevel ? curLevel[1] : 'NOT FOUND');

  const idx = await request('/index.php', { cookie: finalCookie });
  const m = /Username:<\/em>\s*([^<]*)<br \/><em>Security Level:<\/em>\s*([^<]*)/.exec(idx.body);
  console.log('index status=', idx.status, 'session info:', m ? m.slice(1) : 'NOT FOUND');

  const check = await request('/vulnerabilities/xss_r/?name=test', { cookie: finalCookie });
  console.log('check_status=', check.status, 'location=', check.headers.location, 'body len=', check.body.length);

  console.log('---dalfox---');
  const result = spawnSync('dalfox', [
    'url', `http://${host}/vulnerabilities/xss_r/?name=test`,
    '--format', 'json', '--silence', '--no-color', '--only-poc', 'v,r',
    '--workers', '20', '--timeout', '8',
    '--cookies', finalCookie,
  ], { encoding: 'utf8' });
  console.log(result.stdout);
  console.error(result.stderr);
})();
