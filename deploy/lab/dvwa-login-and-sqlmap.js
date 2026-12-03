#!/usr/bin/env node
// Script de verificacion manual: inicia sesion en DVWA, fija nivel de seguridad bajo,
// y corre sqlmap contra el endpoint real de SQL injection con la sesion autenticada.
// Solo para pruebas de este motor, no forma parte del codigo de produccion de SENTINEL.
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

  const login = await request('/login.php', { method: 'POST', cookie, body: { username: 'admin', password: 'password', Login: 'Login', user_token: token1 } });
  const cookieAfterLogin = mergeCookies(cookie, login);

  const secPage = await request('/security.php', { cookie: cookieAfterLogin });
  const secToken = extractToken(secPage.body);
  const cookieAfterSecGet = mergeCookies(cookieAfterLogin, secPage);

  const setSec = await request('/security.php', { method: 'POST', cookie: cookieAfterSecGet, body: { security: 'low', seclev_submit: 'Submit', user_token: secToken } });
  const finalCookie = mergeCookies(cookieAfterSecGet, setSec);

  const afterSec = await request('/security.php', { cookie: finalCookie });
  const curLevel = /currently: <em>([^<]+)<\/em>/.exec(afterSec.body);
  console.log('nivel confirmado:', curLevel ? curLevel[1] : 'NOT FOUND');
  console.log('cookie final:', finalCookie);

  const check = await request('/vulnerabilities/sqli/?id=1&Submit=Submit', { cookie: finalCookie });
  console.log('check_status=', check.status, 'body len=', check.body.length);

  console.log('---sqlmap---');
  const result = spawnSync('sqlmap', [
    '-u', `http://${host}/vulnerabilities/sqli/?id=1&Submit=Submit`,
    '--cookie', finalCookie,
    '--batch',
    '--level', '1',
    '--risk', '1',
    '--timeout', '8',
    '--retries', '1',
    '--disable-coloring',
    '--no-cast',
    '--skip-waf',
  ], { encoding: 'utf8' });
  console.log(result.stdout);
  console.error(result.stderr);
})();
