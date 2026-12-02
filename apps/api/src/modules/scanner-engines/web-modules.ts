import { randomBytes } from 'node:crypto';
import type { HttpClient, HttpResult } from './http-client';
import type { IntensityProfile } from './intensity';
import type { NormalizedFinding, SeverityLevel } from './scanner-engine';
import { ScopeViolation } from './pinned-http';

export class BudgetExceeded extends Error {}

export interface Env {
  http: HttpClient;
  profile: IntensityProfile;
  start: URL;
  signal: AbortSignal;
  findings: NormalizedFinding[];
  coverage: { pages: string[]; forms: number; paramsTested: number; skippedOutOfScope: number; moduleErrors: Record<string, string> };
  aggressive: boolean;
}

const A01 = 'A01:2021-Broken Access Control';
const A03 = 'A03:2021-Injection';
const A05 = 'A05:2021-Security Misconfiguration';

const clip = (s: string, n = 200) => (s.length > n ? `${s.slice(0, n)}...` : s);
const originPath = (u: string) => {
  const x = new URL(u);
  return `${x.protocol}//${x.host}${x.pathname}`;
};
const isHtml = (r: HttpResult) => String(r.headers['content-type'] ?? '').toLowerCase().includes('html');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Envuelve el cliente con presupuesto de peticiones, pausa y cancelacion. */
export function budgeted(inner: HttpClient, p: IntensityProfile, signal: AbortSignal): HttpClient {
  let used = 0;
  let last = 0;
  return async (req) => {
    if (signal.aborted) throw new BudgetExceeded('aborted');
    if (used >= p.maxRequests) throw new BudgetExceeded('request budget');
    used += 1;
    const wait = last + p.delayMs - Date.now();
    if (wait > 0) await sleep(wait);
    last = Date.now();
    return inner(req);
  };
}

/** Una peticion que tolera fuera de alcance y errores de red; el presupuesto agotado si se propaga. */
async function tryGet(env: Env, url: string, req: Partial<Parameters<HttpClient>[0]> = {}): Promise<HttpResult | null> {
  try {
    return await env.http({ url, ...req });
  } catch (e) {
    if (e instanceof BudgetExceeded) throw e;
    if (e instanceof ScopeViolation) {
      env.coverage.skippedOutOfScope += 1;
      return null;
    }
    return null;
  }
}

function add(env: Env, f: Omit<NormalizedFinding, 'endpoint'> & { endpoint: string }): void {
  env.findings.push({ ...f, endpoint: originPath(f.endpoint) });
}

// ---------------------------------------------------------------- crawler

export interface Form {
  action: string;
  method: string;
  fields: string[];
  /** Valor real de cada campo tal como viene en el HTML (crucial para tokens anti-CSRF). */
  fieldValues: Record<string, string>;
  /** Nombres de botones submit: se mandan con el formulario, nunca se atacan. */
  submitFields: string[];
}
/** Un punto de entrada a sondear: una URL con query (GET) o un formulario (GET/POST). */
export interface ProbeTarget {
  action: string;
  method: 'get' | 'post';
  /** nombre de campo -> valor base a partir del cual se prueba. */
  params: Record<string, string>;
  /** Campos que nunca se atacan: van en cada envio con su valor fijo (botones submit, token CSRF). */
  skipFields?: string[];
}
export interface CrawlState {
  pages: Map<string, HttpResult>;
  forms: Form[];
  /** Puntos de entrada con parametros, para sondeo (GET con query y formularios GET/POST). */
  probeTargets: ProbeTarget[];
}

export function extractLinks(html: string, base: string): string[] {
  const out = new Set<string>();
  for (const m of html.matchAll(/\b(?:href|src|action)\s*=\s*["']([^"'#\s]+)["']/gi)) {
    try {
      const u = new URL(m[1], base);
      if (u.protocol === 'http:' || u.protocol === 'https:') out.add(u.toString());
    } catch {
      /* enlace invalido */
    }
  }
  return [...out];
}

function attrValue(tag: string, name: string): string | undefined {
  const m = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i').exec(tag);
  return m?.[1] ?? m?.[2];
}

export function extractForms(html: string, base: string): Form[] {
  const forms: Form[] = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = m[1];
    const action = /action\s*=\s*["']([^"']*)["']/i.exec(attrs)?.[1] ?? '';
    const method = (/method\s*=\s*["']([^"']*)["']/i.exec(attrs)?.[1] ?? 'get').toLowerCase();
    const fields: string[] = [];
    const submitFields: string[] = [];
    // Valor REAL de cada campo (clave para tokens anti-CSRF: 'test' los invalidaria y
    // la app rechazaria el envio entero antes de llegar a ejecutar nada vulnerable).
    const fieldValues: Record<string, string> = {};
    for (const f of m[2].matchAll(/<(input|textarea|select)\b([^>]*)>/gi)) {
      const tag = f[1].toLowerCase();
      const a = f[2];
      const name = attrValue(a, 'name');
      if (!name) continue;
      const type = (attrValue(a, 'type') ?? (tag === 'input' ? 'text' : tag)).toLowerCase();
      if (type === 'button' || type === 'reset' || type === 'image') continue;
      // El boton submit SI se manda como campo normal: muchas apps (DVWA incluida) exigen
      // su nombre/valor en la peticion para ejecutar la logica del formulario. Nunca se
      // ataca (no tiene sentido mandarle payloads), pero su valor fijo va en cada envio.
      fields.push(name);
      fieldValues[name] = attrValue(a, 'value') ?? '';
      if (type === 'submit') submitFields.push(name);
    }
    try {
      const resolved = new URL(action || base, base);
      resolved.hash = ''; // '#' nunca debe mandarse en la peticion real; Node si lo manda tal cual
      forms.push({ action: resolved.toString(), method, fields: [...new Set(fields)], fieldValues, submitFields });
    } catch {
      /* accion invalida */
    }
  }
  return forms;
}

const STATIC_EXT = /\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|mp3|pdf|zip|gz)(?:\?|$)/i;
// Un escaneo autenticado NUNCA debe seguir un enlace que cierre la sesion: perderla a
// mitad del rastreo invalida todo lo que viene despues (DVWA tiene justo este enlace en
// su menu). "signout" cubre variantes comunes (sign-out, sign_out via la barra invertida \-).
const LOGOUT_PATH = /\b(log[-_]?out|sign[-_]?out)\b/i;

export async function crawl(env: Env): Promise<CrawlState> {
  const st: CrawlState = { pages: new Map(), forms: [], probeTargets: [] };
  const queue: Array<{ url: string; depth: number }> = [{ url: env.start.toString(), depth: 0 }];
  const seen = new Set<string>([env.start.toString()]);
  const seenTargets = new Set<string>();
  const addTarget = (action: string, method: 'get' | 'post', params: Record<string, string>, skipFields?: string[]) => {
    const key = `${method} ${action}?${Object.keys(params).sort().join(',')}`;
    if (seenTargets.has(key)) return;
    seenTargets.add(key);
    st.probeTargets.push({ action, method, params, skipFields });
  };

  while (queue.length && st.pages.size < env.profile.maxPages) {
    const { url, depth } = queue.shift()!;
    if (LOGOUT_PATH.test(new URL(url).pathname)) continue; // nunca visitar logout: mataria la sesion para todo lo que sigue
    const r = await tryGet(env, url);
    if (!r || r.status >= 400 || !isHtml(r)) continue;
    st.pages.set(url, r);
    env.coverage.pages.push(originPath(url));
    for (const f of extractForms(r.body, url)) {
      st.forms.push(f);
      if (f.fields.length === 0) continue;
      // Campos de texto normales arrancan en 'test'; los que ya traen un valor del HTML
      // (tokens anti-CSRF, campos ocultos con un id, etc.) conservan ESE valor como base,
      // para no invalidar el envio del formulario antes de siquiera probar nada.
      const params = Object.fromEntries(f.fields.map((name) => [name, f.fieldValues[name] || 'test']));
      addTarget(f.action, f.method === 'post' ? 'post' : 'get', params, f.submitFields);
    }
    if (depth >= env.profile.maxDepth) continue;
    for (const l of extractLinks(r.body, url)) {
      const u = new URL(l);
      if (u.host !== env.start.host || STATIC_EXT.test(u.pathname) || seen.has(l) || LOGOUT_PATH.test(u.pathname)) continue;
      seen.add(l);
      if (u.search) {
        const params: Record<string, string> = {};
        for (const [k, v] of u.searchParams) params[k] = v;
        addTarget(`${u.protocol}//${u.host}${u.pathname}`, 'get', params);
      }
      queue.push({ url: l, depth: depth + 1 });
    }
  }
  env.coverage.forms = st.forms.length;
  return st;
}

// ---------------------------------------------------------------- sensitive paths

interface PathCheck {
  path: string;
  title: string;
  severity: SeverityLevel;
  cwe: string;
  match: (r: HttpResult) => boolean;
  fix: string;
}
const nonHtml = (r: HttpResult) => !isHtml(r);
const body = (re: RegExp) => (r: HttpResult) => re.test(r.body);

/** Ordenadas por valor: el nivel bajo del diccionario usa las primeras. */
export const PATH_CHECKS: PathCheck[] = [
  { path: '/.git/HEAD', title: 'Repositorio .git expuesto', severity: 'high', cwe: 'CWE-538', match: body(/^ref:\s*refs\//), fix: 'Bloquear el acceso a /.git y no desplegar el directorio.' },
  { path: '/.env', title: 'Archivo .env expuesto', severity: 'critical', cwe: 'CWE-538', match: body(/^[A-Z][A-Z0-9_]{2,}\s*=/m), fix: 'Sacar .env del directorio publico y rotar los secretos expuestos.' },
  { path: '/.git/config', title: 'Configuracion de .git expuesta', severity: 'high', cwe: 'CWE-538', match: body(/\[core\]/), fix: 'Bloquear el acceso a /.git.' },
  { path: '/.svn/entries', title: 'Repositorio .svn expuesto', severity: 'high', cwe: 'CWE-538', match: nonHtml, fix: 'Bloquear /.svn.' },
  { path: '/backup.zip', title: 'Respaldo descargable (backup.zip)', severity: 'high', cwe: 'CWE-530', match: nonHtml, fix: 'Quitar respaldos del directorio publico.' },
  { path: '/backup.sql', title: 'Volcado SQL expuesto', severity: 'critical', cwe: 'CWE-530', match: body(/(CREATE TABLE|INSERT INTO|DROP TABLE)/i), fix: 'Quitar volcados de base de datos del directorio publico.' },
  { path: '/dump.sql', title: 'Volcado SQL expuesto', severity: 'critical', cwe: 'CWE-530', match: body(/(CREATE TABLE|INSERT INTO)/i), fix: 'Quitar volcados de base de datos del directorio publico.' },
  { path: '/database.sql', title: 'Volcado SQL expuesto', severity: 'critical', cwe: 'CWE-530', match: body(/(CREATE TABLE|INSERT INTO)/i), fix: 'Quitar volcados de base de datos del directorio publico.' },
  { path: '/wp-config.php.bak', title: 'Copia de wp-config expuesta', severity: 'critical', cwe: 'CWE-530', match: body(/DB_PASSWORD/), fix: 'Quitar copias de configuracion.' },
  { path: '/config.php.bak', title: 'Copia de configuracion expuesta', severity: 'high', cwe: 'CWE-530', match: body(/(password|passwd|secret)/i), fix: 'Quitar copias de configuracion.' },
  { path: '/server-status', title: 'server-status de Apache accesible', severity: 'medium', cwe: 'CWE-200', match: body(/Apache Server Status/i), fix: 'Restringir /server-status a localhost.' },
  { path: '/server-info', title: 'server-info de Apache accesible', severity: 'medium', cwe: 'CWE-200', match: body(/Apache Server Information/i), fix: 'Restringir /server-info.' },
  { path: '/phpinfo.php', title: 'phpinfo() expuesto', severity: 'medium', cwe: 'CWE-200', match: body(/phpinfo\(\)|PHP Version/i), fix: 'Eliminar phpinfo.php.' },
  { path: '/info.php', title: 'phpinfo() expuesto', severity: 'medium', cwe: 'CWE-200', match: body(/phpinfo\(\)|PHP Version/i), fix: 'Eliminar info.php.' },
  { path: '/actuator/env', title: 'Spring Actuator /env expuesto', severity: 'high', cwe: 'CWE-200', match: body(/"propertySources"|"activeProfiles"/), fix: 'Proteger o desactivar los endpoints de Actuator.' },
  { path: '/actuator/heapdump', title: 'Spring Actuator heapdump expuesto', severity: 'critical', cwe: 'CWE-200', match: nonHtml, fix: 'Desactivar heapdump.' },
  { path: '/actuator', title: 'Spring Actuator expuesto', severity: 'medium', cwe: 'CWE-200', match: body(/"_links"/), fix: 'Proteger los endpoints de Actuator.' },
  { path: '/swagger.json', title: 'Documentacion de API publica (swagger.json)', severity: 'low', cwe: 'CWE-200', match: body(/"swagger"|"openapi"/), fix: 'Restringir la documentacion en produccion.' },
  { path: '/openapi.json', title: 'Documentacion de API publica (openapi.json)', severity: 'low', cwe: 'CWE-200', match: body(/"openapi"/), fix: 'Restringir la documentacion en produccion.' },
  { path: '/v2/api-docs', title: 'Documentacion de API publica', severity: 'low', cwe: 'CWE-200', match: body(/"swagger"/), fix: 'Restringir la documentacion en produccion.' },
  { path: '/api/docs', title: 'Documentacion de API publica', severity: 'info', cwe: 'CWE-200', match: body(/swagger|openapi/i), fix: 'Restringir la documentacion en produccion.' },
  { path: '/.htpasswd', title: '.htpasswd expuesto', severity: 'high', cwe: 'CWE-538', match: body(/^[^:\s]+:\S+/m), fix: 'Mover .htpasswd fuera del directorio publico.' },
  { path: '/.htaccess', title: '.htaccess legible', severity: 'low', cwe: 'CWE-538', match: body(/(RewriteEngine|AuthType|Require )/i), fix: 'Denegar la lectura de .htaccess.' },
  { path: '/web.config', title: 'web.config legible', severity: 'medium', cwe: 'CWE-538', match: body(/<configuration/i), fix: 'Denegar la lectura de web.config.' },
  { path: '/composer.json', title: 'composer.json expuesto', severity: 'low', cwe: 'CWE-200', match: body(/"require"/), fix: 'Quitar archivos de dependencias del directorio publico.' },
  { path: '/package.json', title: 'package.json expuesto', severity: 'low', cwe: 'CWE-200', match: body(/"dependencies"|"scripts"/), fix: 'Quitar archivos de dependencias del directorio publico.' },
  { path: '/.DS_Store', title: '.DS_Store expuesto', severity: 'low', cwe: 'CWE-538', match: (r) => r.body.startsWith('\u0000\u0000\u0000\u0001Bud1'), fix: 'Quitar .DS_Store.' },
  { path: '/id_rsa', title: 'Posible clave privada SSH expuesta', severity: 'critical', cwe: 'CWE-321', match: body(/BEGIN (RSA|OPENSSH) PRIVATE KEY/), fix: 'Quitar la clave y rotarla.' },
  { path: '/admin/', title: 'Panel /admin/ accesible', severity: 'info', cwe: 'CWE-200', match: (r) => r.status === 200 && isHtml(r), fix: 'Restringir el panel por IP o autenticacion.' },
  { path: '/phpmyadmin/', title: 'phpMyAdmin accesible', severity: 'medium', cwe: 'CWE-200', match: body(/phpMyAdmin/i), fix: 'Restringir phpMyAdmin por IP o quitarlo.' },
  { path: '/adminer.php', title: 'Adminer accesible', severity: 'medium', cwe: 'CWE-200', match: body(/Adminer/i), fix: 'Quitar Adminer.' },
  { path: '/.well-known/security.txt', title: 'security.txt presente', severity: 'info', cwe: 'CWE-200', match: body(/Contact:/i), fix: 'Informativo.' },
  { path: '/crossdomain.xml', title: 'crossdomain.xml permisivo', severity: 'low', cwe: 'CWE-942', match: body(/allow-access-from[^>]*domain="\*"/i), fix: 'Restringir los dominios permitidos.' },
  { path: '/robots.txt', title: 'robots.txt lista rutas ocultas', severity: 'info', cwe: 'CWE-200', match: body(/Disallow:\s*\/\S+/i), fix: 'No usar robots.txt para ocultar rutas sensibles.' },
];
// Extension del diccionario para el nivel agresivo.
const EXTRA_BACKUPS = ['index.php~', 'index.php.bak', 'index.php.old', 'index.html.bak', 'app.zip', 'site.zip', 'www.zip', 'db.sql', 'data.sql', 'backup.tar.gz', 'backup.tar', 'old.zip', 'config.old', 'config.bak', 'settings.py.bak', 'application.yml', 'application.properties', 'appsettings.json', 'secrets.json', 'credentials.json', 'docker-compose.yml', 'Dockerfile', '.dockerenv', '.npmrc', '.bash_history', 'error_log', 'error.log', 'access.log', 'debug.log', 'storage/logs/laravel.log', 'logs/error.log', 'test.php', 'test.html', 'temp.php', 'upload.php', 'console', 'debug', 'metrics', 'health', 'graphql', 'api/v1/users', 'api/users', 'api/swagger'];
for (const p of EXTRA_BACKUPS) {
  PATH_CHECKS.push({
    path: `/${p}`, title: `Recurso sensible accesible: /${p}`, severity: 'medium', cwe: 'CWE-538',
    match: (r) => r.status === 200 && (nonHtml(r) || /(password|secret|api[_-]?key|token|Traceback|Exception)/i.test(r.body)),
    fix: 'Quitar el recurso del directorio publico o restringir el acceso.',
  });
}

export async function sensitivePaths(env: Env): Promise<void> {
  const origin = env.start.origin;
  // Linea base para detectar paginas "soft 404" que responden 200 a todo.
  const probe = await tryGet(env, `${origin}/sentinel-${randomBytes(6).toString('hex')}`);
  const soft404 = probe?.status === 200;
  const list = PATH_CHECKS.slice(0, env.profile.pathListSize);
  for (const c of list) {
    if (env.signal.aborted) return;
    const r = await tryGet(env, `${origin}${c.path}`);
    if (!r || r.status !== 200) continue;
    if (soft404 && probe && r.body === probe.body) continue;
    if (!c.match(r)) continue;
    add(env, {
      ruleId: `path.${c.path.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').toLowerCase()}`,
      title: c.title,
      description: `La ruta ${c.path} responde 200 y su contenido coincide con el patron esperado.`,
      severity: c.severity, cwe: c.cwe, owasp: A05, endpoint: `${origin}${c.path}`,
      evidence: { status: r.status, contentType: String(r.headers['content-type'] ?? ''), sample: clip(r.body.replace(/[^\x20-\x7e\n]/g, '.'), 120) },
      remediation: c.fix,
    });
  }
}

// ---------------------------------------------------------------- methods, cors, listing, errors

export async function httpMethods(env: Env): Promise<void> {
  const url = env.start.toString();
  const opt = await tryGet(env, url, { method: 'OPTIONS' });
  const allow = String(opt?.headers['allow'] ?? '');
  const risky = allow.split(',').map((s) => s.trim().toUpperCase()).filter((m) => ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PATCH'].includes(m));
  if (risky.length) {
    add(env, {
      ruleId: 'methods.risky-allowed', title: `Metodos HTTP riesgosos anunciados: ${risky.join(', ')}`,
      description: 'El servidor anuncia metodos que normalmente no deben estar abiertos al publico. No se probaron con escritura.',
      severity: 'low', cwe: 'CWE-749', owasp: A05, endpoint: url, evidence: { allow },
      remediation: 'Deshabilitar los metodos que la aplicacion no use.',
    });
  }
  const tr = await tryGet(env, url, { method: 'TRACE', headers: { 'x-sentinel-probe': 'trace-check' } });
  if (tr && tr.status === 200 && /x-sentinel-probe/i.test(tr.body)) {
    add(env, {
      ruleId: 'methods.trace-enabled', title: 'TRACE habilitado',
      description: 'El servidor responde a TRACE devolviendo la peticion, lo que permite robo de cabeceras (XST).',
      severity: 'medium', cwe: 'CWE-16', owasp: A05, endpoint: url, evidence: { status: tr.status },
      remediation: 'Deshabilitar TRACE (TraceEnable off).',
    });
  }
}

export async function cors(env: Env): Promise<void> {
  const url = env.start.toString();
  const evil = 'https://evil.sentinel.test';
  const r = await tryGet(env, url, { headers: { origin: evil } });
  if (!r) return;
  const acao = String(r.headers['access-control-allow-origin'] ?? '');
  const creds = String(r.headers['access-control-allow-credentials'] ?? '').toLowerCase() === 'true';
  if (acao === evil || (acao === '*' && creds)) {
    add(env, {
      ruleId: creds ? 'cors.reflect-with-credentials' : 'cors.reflect-origin',
      title: creds ? 'CORS refleja cualquier origen con credenciales' : 'CORS refleja cualquier origen',
      description: 'La respuesta permite a un origen arbitrario leer respuestas del sitio.',
      severity: creds ? 'high' : 'low', cwe: 'CWE-942', owasp: A05, endpoint: url,
      evidence: { sentOrigin: evil, 'access-control-allow-origin': acao, 'access-control-allow-credentials': creds },
      remediation: 'Usar una lista fija de origenes permitidos y no combinar con credenciales.',
    });
  }
}

const ERR_PATTERNS: Array<[RegExp, string]> = [
  [/Traceback \(most recent call last\)/, 'Python traceback'],
  [/at [\w$.]+\([\w$.]+\.java:\d+\)/, 'Java stack trace'],
  [/(Fatal error|Warning|Notice): .* in \S+ on line \d+/, 'PHP error'],
  [/System\.\w+Exception: /, '.NET exception'],
  [/(node_modules|at Object\.<anonymous>|at Module\._compile)/, 'Node stack trace'],
  [/Whitelabel Error Page/, 'Spring error page'],
];

export function checkPageContent(env: Env, pages: Map<string, HttpResult>): void {
  for (const [url, r] of pages) {
    if (/<title>\s*Index of \//i.test(r.body)) {
      add(env, {
        ruleId: 'content.directory-listing', title: 'Listado de directorio habilitado',
        description: 'El servidor muestra el contenido del directorio.', severity: 'medium', cwe: 'CWE-548', owasp: A05,
        endpoint: url, evidence: { status: r.status, title: 'Index of /' },
        remediation: 'Deshabilitar autoindex / Options -Indexes.',
      });
    }
    for (const [re, label] of ERR_PATTERNS) {
      const m = re.exec(r.body);
      if (m) {
        add(env, {
          ruleId: 'content.error-disclosure', title: `Error detallado visible: ${label}`,
          description: 'La pagina muestra trazas o errores internos que ayudan a un atacante.', severity: 'low', cwe: 'CWE-209',
          owasp: A05, endpoint: url, evidence: { kind: label, sample: clip(m[0], 120) },
          remediation: 'Mostrar paginas de error genericas y registrar el detalle solo en el servidor.',
        });
        break;
      }
    }
  }
}

// ---------------------------------------------------------------- parameter probes

const SQL_ERRORS = /(you have an error in your sql syntax|warning: mysql|unclosed quotation mark|quoted string not properly terminated|pg_query\(\)|PSQLException|syntax error at or near|SQLite3?::|sqlite_error|ORA-\d{5}|SQLSTATE\[|System\.Data\.SqlClient|mysqli?_)/i;
const REDIRECT_PARAMS = /^(next|url|redirect|redirect_uri|redirect_url|return|returnurl|return_to|dest|destination|continue|goto|target|r|u)$/i;
// Marcadores de inyeccion de comandos: no destructivos, solo observables en texto (echo/print/sleep).
const CMD_MARK = () => `sntlcmd${randomBytes(4).toString('hex')}`;
// SSTI: motores de plantillas evaluan la expresion aritmetica si son vulnerables; 49 es la prueba.
const SSTI_PAYLOADS = ['{{7*7}}', '${7*7}', '<%= 7*7 %>', '#{7*7}'];

/** Envia una peticion probando el campo `name` con `value`, dejando los demas en su valor base. */
// Nombres tipicos de token anti-CSRF. DVWA (user_token) y otras apps los renuevan por
// pagina o por envio; sin releerlos justo antes de enviar, el formulario se rechaza por
// token vencido ANTES de llegar a probar nada, dando un falso "no vulnerable".
const CSRF_FIELD = /^(csrf|csrf_token|_csrf|_token|user_token|authenticity_token|csrfmiddlewaretoken)$/i;

/** Si el formulario tiene un campo de token, trae una pagina fresca y devuelve su valor actual. */
async function freshCsrfToken(env: Env, t: ProbeTarget): Promise<Record<string, string>> {
  const tokenField = Object.keys(t.params).find((k) => CSRF_FIELD.test(k));
  if (!tokenField) return {};
  // La pagina que sirve el formulario (sin query ni payload) es la fuente del token actual.
  const page = await tryGet(env, t.action);
  if (!page) return {};
  const m = new RegExp(`name=['"]${tokenField}['"][^>]*value=['"]([^'"]+)['"]`, 'i').exec(page.body)
    ?? new RegExp(`value=['"]([^'"]+)['"][^>]*name=['"]${tokenField}['"]`, 'i').exec(page.body);
  return m ? { [tokenField]: m[1] } : {};
}

async function probeOnce(env: Env, t: ProbeTarget, name: string, value: string): Promise<HttpResult | null> {
  const params = { ...t.params, [name]: value };
  if (t.method === 'get') {
    const u = new URL(t.action);
    for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
    return tryGet(env, u.toString());
  }
  return tryGet(env, t.action, { method: 'POST', body: new URLSearchParams(params).toString(), headers: { 'content-type': 'application/x-www-form-urlencoded' } });
}

export async function parameterProbes(env: Env, st: CrawlState): Promise<void> {
  const mods = new Set(env.profile.modules);
  let tested = 0;
  const max = env.profile.maxParamProbes;
  for (const t of st.probeTargets) {
    const tokenField = Object.keys(t.params).find((k) => CSRF_FIELD.test(k));
    const skip = new Set(t.skipFields ?? []);
    // Si el formulario tiene token anti-CSRF, cada envio real pide una pagina fresca justo
    // antes y usa su token: algunos backends (DVWA) invalidan el token en cada envio, asi
    // que reusar el que se vio al rastrear rechazaria toda la prueba antes de ejecutarla.
    const send = tokenField
      ? async (name: string, value: string) => {
          Object.assign(t.params, await freshCsrfToken(env, t));
          return probeOnce(env, t, name, value);
        }
      : (name: string, value: string) => probeOnce(env, t, name, value);

    for (const name of Object.keys(t.params)) {
      if (tested >= max) return;
      tested += 1;
      env.coverage.paramsTested = tested;
      if (name === tokenField || skip.has(name)) continue; // token CSRF y botones submit: van fijos, nunca se atacan
      const baseline = await send(name, t.params[name]);
      if (!baseline) continue;

      if (mods.has('reflected-xss')) {
        const mark = `sntl${randomBytes(4).toString('hex')}`;
        const payloads = [`${mark}"'<x>`, ...(env.aggressive ? [`"><${mark}>`] : [])];
        for (const p of payloads) {
          const r = await send(name, p);
          if (r && isHtml(r) && r.body.includes(p)) {
            add(env, {
              ruleId: 'xss.reflected', title: `XSS reflejado probable en parametro "${name}" (${t.method.toUpperCase()})`,
              description: 'El valor enviado vuelve en la respuesta sin codificar caracteres HTML (<, >, comillas).',
              severity: 'high', cwe: 'CWE-79', owasp: A03, endpoint: t.action, parameter: name,
              evidence: { marker: p, reflectedRaw: true, status: r.status, method: t.method },
              remediation: 'Codificar la salida segun el contexto (HTML, atributo, JS) y aplicar una CSP.',
            });
            break;
          }
        }
      }

      if (mods.has('sql-injection-error')) {
        const payloads = ["'", ...(env.aggressive ? ['"', '\\', "')"] : [])];
        for (const p of payloads) {
          const r = await send(name, `${t.params[name]}${p}`);
          if (r && SQL_ERRORS.test(r.body) && !SQL_ERRORS.test(baseline.body)) {
            const m = SQL_ERRORS.exec(r.body)!;
            add(env, {
              ruleId: 'sqli.error-based', title: `Posible inyeccion SQL en parametro "${name}" (${t.method.toUpperCase()})`,
              description: 'Una comilla en el parametro produjo un mensaje de error de base de datos que no aparece con el valor normal.',
              severity: 'high', cwe: 'CWE-89', owasp: A03, endpoint: t.action, parameter: name,
              evidence: { payload: p, dbError: clip(m[0], 100), status: r.status, method: t.method },
              remediation: 'Usar consultas parametrizadas en todo acceso a la base de datos.',
            });
            break;
          }
        }
      }

      if (mods.has('open-redirect') && t.method === 'get' && REDIRECT_PARAMS.test(name)) {
        const target = 'https://sentinel-redirect.invalid/x';
        const r = await send(name, target);
        const loc = String(r?.headers.location ?? '');
        if (r && r.status >= 300 && r.status < 400 && loc.startsWith(target)) {
          add(env, {
            ruleId: 'redirect.open', title: `Redireccion abierta en parametro "${name}"`,
            description: 'El sitio redirige a una URL externa elegida por quien hace la peticion.', severity: 'medium',
            cwe: 'CWE-601', owasp: A01, endpoint: t.action, parameter: name,
            evidence: { status: r.status, location: loc }, remediation: 'Validar el destino contra una lista de rutas internas.',
          });
        }
      }

      if (mods.has('command-injection')) {
        const mark = CMD_MARK();
        // Prueba de control: el mismo marcador, en texto normal, SIN sintaxis de shell.
        // Si una pagina solo refleja la entrada (como un campo de texto cualquiera), el
        // marcador aparece igual aqui dentro del valor completo del parametro. La prueba
        // real es si el payload CON ; | ` deja el marcador SOLO (la salida de un "echo"
        // real), en vez de dejar tambien los metacaracteres del payload junto a el, que es
        // lo que pasa cuando el servidor solo refleja texto sin ejecutar nada.
        const control = await send(name, `${t.params[name]}${mark}`);
        const controlReflectsPayloadWhole = control ? control.body.includes(`${t.params[name]}${mark}`) : false;
        const payloads = [`;echo ${mark};`, `|echo ${mark}`, `` + '`echo ' + mark + '`', ...(env.aggressive ? [`$(echo ${mark})`, `&& echo ${mark} &&`] : [])];
        for (const p of payloads) {
          const sent = `${t.params[name]}${p}`;
          const r = await send(name, sent);
          if (!r || !r.body.includes(mark) || baseline.body.includes(mark)) continue;
          // Si el cuerpo entero enviado (con los metacaracteres) sigue presente tal cual,
          // es reflejo literal: el servidor no interpreto nada, solo mostro lo que mandamos.
          if (controlReflectsPayloadWhole && r.body.includes(sent)) continue;
          add(env, {
            ruleId: 'cmdi.echo-based', title: `Posible inyeccion de comandos en parametro "${name}" (${t.method.toUpperCase()})`,
            description: 'Un comando "echo" enviado dentro de sintaxis de shell corrio: su salida aparece sola, sin los metacaracteres del payload.',
            severity: 'critical', cwe: 'CWE-78', owasp: A03, endpoint: t.action, parameter: name,
            evidence: { payload: clip(p, 60), marker: mark, status: r.status, method: t.method },
            remediation: 'Nunca pasar entrada de usuario a un shell; usar APIs especificas sin interprete de comandos.',
          });
          break;
        }
      }

      if (mods.has('ssti')) {
        for (const p of SSTI_PAYLOADS) {
          const r = await send(name, p);
          // Si "49" aparece pero el payload en si tambien sigue completo en el cuerpo
          // (p. ej. "{{7*7}}" sin cambios), es reflejo literal, no evaluacion: se descarta.
          if (r && isHtml(r) && r.body.includes('49') && !r.body.includes(p) && !baseline.body.includes('49')) {
            add(env, {
              ruleId: 'ssti.arithmetic', title: `Posible inyeccion de plantillas (SSTI) en parametro "${name}" (${t.method.toUpperCase()})`,
              description: 'El motor de plantillas evaluo una expresion aritmetica enviada como dato (7*7 = 49 aparecio en la respuesta, no el texto original).',
              severity: 'critical', cwe: 'CWE-1336', owasp: A03, endpoint: t.action, parameter: name,
              evidence: { payload: p, status: r.status, method: t.method },
              remediation: 'No incrustar entrada de usuario en plantillas sin saneamiento; usar un motor en modo sandbox.',
            });
            break;
          }
        }
      }
    }
  }
}
