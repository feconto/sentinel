import type { HttpClient, HttpResult } from './http-client';

export interface Credential {
  username: string;
  password: string;
}

/** Una linea "usuario:clave" por credencial. Lineas vacias o mal formadas se ignoran. */
export function parseCredentials(text: string): Credential[] {
  const out: Credential[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const i = line.indexOf(':');
    if (i <= 0 || i === line.length - 1) continue;
    out.push({ username: line.slice(0, i).trim(), password: line.slice(i + 1).trim() });
  }
  return out.slice(0, 10); // tope defensivo
}

export interface LoginForm {
  action: string;
  method: 'get' | 'post';
  usernameField: string;
  passwordField: string;
  /** Otros campos del formulario (tokens anti-CSRF, campos ocultos) con su valor por defecto. */
  hiddenFields: Record<string, string>;
  /** Boton submit con su name=value, p.ej. {Login: 'Login'} en DVWA. Algunos backends lo exigen. */
  submitField?: { name: string; value: string };
}

const FIELD_RE = /<(input|select|textarea)\b([^>]*)>/gi;
function attr(tag: string, name: string): string | undefined {
  // Las comillas pueden ser dobles o simples (DVWA usa simples en el campo oculto).
  const m = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i').exec(tag);
  return m?.[1] ?? m?.[2];
}

/** Busca el primer <form> con un campo de contrasena. */
export function findLoginForm(html: string, base: string): LoginForm | null {
  for (const fm of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const formAttrs = fm[1];
    const body = fm[2];
    let usernameField: string | undefined;
    let passwordField: string | undefined;
    let submitField: { name: string; value: string } | undefined;
    const hidden: Record<string, string> = {};
    for (const f of body.matchAll(FIELD_RE)) {
      const tag = f[1].toLowerCase();
      const a = f[2];
      const type = (attr(a, 'type') ?? (tag === 'input' ? 'text' : tag)).toLowerCase();
      const name = attr(a, 'name');
      if (!name) continue;
      if (type === 'password') {
        passwordField = name;
      } else if (type === 'hidden') {
        hidden[name] = attr(a, 'value') ?? '';
      } else if (type === 'submit') {
        // Algunos backends (DVWA) exigen el nombre/valor del boton en el POST.
        submitField = { name, value: attr(a, 'value') ?? 'Submit' };
      } else if (!usernameField && (type === 'text' || type === 'email' || tag === 'input')) {
        if (/user|login|email|name/i.test(name)) usernameField = name;
      }
    }
    if (!passwordField) continue;
    if (!usernameField) {
      // reintenta: primer campo de texto visible, sea el nombre que sea
      const first = [...body.matchAll(FIELD_RE)].find(
        (f) => f[1].toLowerCase() === 'input' && (attr(f[2], 'type') ?? 'text').toLowerCase() === 'text',
      );
      usernameField = first ? attr(first[2], 'name') : undefined;
    }
    if (!usernameField) continue;
    const action = attr(formAttrs, 'action') || base;
    const method = (attr(formAttrs, 'method') ?? 'get').toLowerCase() === 'post' ? 'post' : 'get';
    let resolved: string;
    try {
      resolved = new URL(action, base).toString();
    } catch {
      continue;
    }
    return { action: resolved, method, usernameField, passwordField, hiddenFields: hidden, submitField };
  }
  return null;
}

/** Jarra de cookies minima: solo nombre=valor, sin atributos (uso interno, mismo host). */
export class CookieJar {
  private jar = new Map<string, string>();

  apply(headers: Record<string, string> = {}): Record<string, string> {
    if (this.jar.size === 0) return headers;
    return { ...headers, cookie: [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ') };
  }

  absorb(r: HttpResult): void {
    const raw = r.headers['set-cookie'];
    const list = raw === undefined ? [] : Array.isArray(raw) ? raw : [raw];
    for (const c of list) {
      const pair = c.split(';')[0];
      const i = pair.indexOf('=');
      if (i > 0) this.jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
  }

  snapshot(): Record<string, string> {
    return Object.fromEntries(this.jar);
  }
}

export interface LoginAttemptResult {
  ok: boolean;
  username: string;
  jar?: CookieJar;
  loginPageStatus: number;
  reason?: 'no_form' | 'all_credentials_failed' | 'request_failed';
}

/** Un GET sin seguir el formulario cuenta como "logueado" si ya no hay form con password. */
function looksLoggedOut(html: string): boolean {
  return findLoginForm(html, 'http://x/') !== null;
}

/**
 * Prueba credenciales contra el formulario de login de loginUrl, una tras otra.
 * El POST del login puede responder 302/200 igual acierte o no la clave (DVWA lo hace);
 * por eso el exito se confirma visitando checkUrl (por defecto la propia loginUrl) y
 * comprobando que ya no exija login. Usa la primera credencial que pase esa comprobacion.
 */
export async function attemptLogin(
  http: HttpClient,
  loginUrl: string,
  credentials: Credential[],
  /** Pagina protegida a confirmar tras el intento. Por defecto, la propia loginUrl. */
  checkUrl: string = loginUrl,
): Promise<LoginAttemptResult> {
  let lastStatus = 0;

  for (const [idx, cred] of credentials.entries()) {
    if (idx > 0) await new Promise((r) => setTimeout(r, 600)); // da tiempo a que la sesion anterior termine de escribirse
    // Pagina fresca por intento: algunos sitios (DVWA) invalidan el token anti-CSRF
    // o la sesion tras un intento fallido, y reusar el token viejo rechaza todo.
    const jar = new CookieJar();
    const page = await http({ url: loginUrl, headers: jar.apply() });
    jar.absorb(page);
    lastStatus = page.status;
    const form = findLoginForm(page.body, loginUrl);
    if (!form) {
      // No hay formulario de login: puede que ya no exista 'password' en la pagina
      // (algo distinto de un login, p.ej. ya autenticado) o que loginUrl este mal.
      if (credentials.indexOf(cred) === 0) return { ok: false, username: '', loginPageStatus: page.status, reason: 'no_form' };
      continue;
    }

    const params = new URLSearchParams({
      ...form.hiddenFields,
      [form.usernameField]: cred.username,
      [form.passwordField]: cred.password,
      ...(form.submitField ? { [form.submitField.name]: form.submitField.value } : {}),
    });
    const submit =
      form.method === 'post'
        ? await http({ url: form.action, method: 'POST', body: params.toString(), headers: jar.apply() })
        : await http({ url: `${form.action}${form.action.includes('?') ? '&' : '?'}${params.toString()}`, headers: jar.apply() });
    jar.absorb(submit);

    // DVWA (y sitios similares) responden 302 al login tanto si la clave es correcta como si no,
    // y la propia pagina de login puede volver a mostrar el formulario sin importar la sesion.
    // La unica prueba real de exito es visitar la pagina objetivo (checkUrl): un cuerpo con
    // formulario de login es fallo, y una redireccion (3xx) de vuelta al login tambien lo es
    // (un cuerpo 3xx suele venir vacio, y un vacio NUNCA debe leerse como "sin formulario = ok").
    let confirm = await http({ url: checkUrl, headers: jar.apply() });
    jar.absorb(confirm);
    if (confirm.status >= 300 && confirm.status < 400 && confirm.headers.location) {
      const next = new URL(confirm.headers.location, checkUrl).toString();
      if (next === loginUrl || next.includes('login')) continue; // redirigio de vuelta al login: fallo
      confirm = await http({ url: next, headers: jar.apply() });
      jar.absorb(confirm);
    }
    if (confirm.status < 400 && !looksLoggedOut(confirm.body)) {
      return { ok: true, username: cred.username, jar, loginPageStatus: confirm.status };
    }
  }
  return { ok: false, username: '', loginPageStatus: lastStatus, reason: 'all_credentials_failed' };
}
