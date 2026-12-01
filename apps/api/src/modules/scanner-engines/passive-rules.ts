import type { NormalizedFinding } from './scanner-engine';

export interface ObservedResponse {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  headers: Record<string, string | string[] | undefined>;
}

const A05 = 'A05:2021-Security Misconfiguration';
const A02 = 'A02:2021-Cryptographic Failures';

function endpointOf(url: string): string {
  const u = new URL(url);
  return `${u.protocol}//${u.host}${u.pathname}`;
}

function header(h: ObservedResponse['headers'], name: string): string | undefined {
  const v = h[name.toLowerCase()];
  if (v === undefined) return undefined;
  return Array.isArray(v) ? v.join(', ') : v;
}

const clip = (s: string, n = 300) => (s.length > n ? `${s.slice(0, n)}...` : s);

/**
 * Reglas pasivas: solo leen la respuesta de un GET normal. No envian payloads.
 * Cada hallazgo es una observacion directa de la cabecera, no una suposicion.
 */
export function analyzePassive(r: ObservedResponse): NormalizedFinding[] {
  const out: NormalizedFinding[] = [];
  const endpoint = endpointOf(r.finalUrl);
  const https = r.finalUrl.startsWith('https:');
  const h = r.headers;

  if (r.requestedUrl.startsWith('http:') && !https) {
    out.push({
      ruleId: 'passive.http-no-https-redirect',
      title: 'HTTP no redirige a HTTPS',
      description: 'El sitio responde por HTTP sin redirigir a HTTPS. El trafico puede leerse o alterarse en transito.',
      severity: 'medium',
      cwe: 'CWE-319',
      owasp: A02,
      endpoint,
      evidence: { requestedUrl: r.requestedUrl, finalUrl: r.finalUrl, status: r.status },
      remediation: 'Redirigir todo HTTP a HTTPS (301) y activar HSTS.',
    });
  }

  if (https && !header(h, 'strict-transport-security')) {
    out.push({
      ruleId: 'passive.hsts-missing',
      title: 'Falta Strict-Transport-Security',
      description: 'La respuesta HTTPS no incluye HSTS; un atacante en la red puede forzar HTTP en la primera visita.',
      severity: 'low',
      cwe: 'CWE-319',
      owasp: A05,
      endpoint,
      evidence: { header: 'strict-transport-security', present: false },
      remediation: 'Agregar "Strict-Transport-Security: max-age=31536000; includeSubDomains".',
    });
  }

  const csp = header(h, 'content-security-policy');
  if (!csp) {
    out.push({
      ruleId: 'passive.csp-missing',
      title: 'Falta Content-Security-Policy',
      description: 'Sin CSP el navegador no limita los origenes de scripts, lo que facilita explotar un XSS.',
      severity: 'medium',
      cwe: 'CWE-693',
      owasp: A05,
      endpoint,
      evidence: { header: 'content-security-policy', present: false },
      remediation: "Definir una CSP restrictiva, por ejemplo \"default-src 'self'\".",
    });
  }

  if ((header(h, 'x-content-type-options') ?? '').toLowerCase() !== 'nosniff') {
    out.push({
      ruleId: 'passive.xcto-missing',
      title: 'Falta X-Content-Type-Options: nosniff',
      description: 'El navegador puede adivinar el tipo de contenido y ejecutar archivos como script.',
      severity: 'low',
      cwe: 'CWE-693',
      owasp: A05,
      endpoint,
      evidence: { header: 'x-content-type-options', value: header(h, 'x-content-type-options') ?? null },
      remediation: 'Agregar "X-Content-Type-Options: nosniff".',
    });
  }

  const xfo = header(h, 'x-frame-options');
  if (!xfo && !(csp ?? '').toLowerCase().includes('frame-ancestors')) {
    out.push({
      ruleId: 'passive.clickjacking',
      title: 'Sin proteccion contra clickjacking',
      description: 'No hay X-Frame-Options ni CSP frame-ancestors; la pagina puede incrustarse en otro sitio.',
      severity: 'medium',
      cwe: 'CWE-1021',
      owasp: A05,
      endpoint,
      evidence: { 'x-frame-options': null, 'csp-frame-ancestors': false },
      remediation: "Agregar \"Content-Security-Policy: frame-ancestors 'self'\" o \"X-Frame-Options: DENY\".",
    });
  }

  if (!header(h, 'referrer-policy')) {
    out.push({
      ruleId: 'passive.referrer-policy-missing',
      title: 'Falta Referrer-Policy',
      description: 'Sin Referrer-Policy, URLs internas pueden filtrarse a terceros en la cabecera Referer.',
      severity: 'info',
      cwe: 'CWE-200',
      owasp: A05,
      endpoint,
      evidence: { header: 'referrer-policy', present: false },
      remediation: 'Agregar "Referrer-Policy: strict-origin-when-cross-origin".',
    });
  }

  const server = header(h, 'server');
  if (server && /\d/.test(server)) {
    out.push({
      ruleId: 'passive.server-version-disclosure',
      title: 'La cabecera Server revela version',
      description: 'Publicar la version del servidor ayuda a buscar vulnerabilidades conocidas.',
      severity: 'low',
      cwe: 'CWE-497',
      owasp: A05,
      endpoint,
      evidence: { header: 'server', value: clip(server) },
      remediation: 'Ocultar la version (p. ej. "server_tokens off" en Nginx).',
    });
  }

  const powered = header(h, 'x-powered-by');
  if (powered) {
    out.push({
      ruleId: 'passive.x-powered-by',
      title: 'La cabecera X-Powered-By revela tecnologia',
      description: 'Indica el framework o lenguaje usado, util para un atacante.',
      severity: 'low',
      cwe: 'CWE-497',
      owasp: A05,
      endpoint,
      evidence: { header: 'x-powered-by', value: clip(powered) },
      remediation: 'Quitar X-Powered-By.',
    });
  }

  const rawCookies = h['set-cookie'];
  const cookies = rawCookies === undefined ? [] : Array.isArray(rawCookies) ? rawCookies : [rawCookies];
  for (const c of cookies) {
    const [pair, ...attrs] = c.split(';').map((s) => s.trim());
    const name = (pair ?? '').split('=')[0] || '(sin nombre)';
    const a = attrs.map((x) => x.toLowerCase());
    // Solo se guardan nombre y atributos; nunca el valor de la cookie.
    const evidence = { cookie: name, attributes: attrs.map((x) => x.split('=')[0]) };
    if (https && !a.includes('secure')) {
      out.push({
        ruleId: 'passive.cookie-no-secure', title: `Cookie sin Secure: ${name}`,
        description: 'La cookie puede enviarse por HTTP sin cifrar.', severity: 'low', cwe: 'CWE-614', owasp: A05,
        endpoint, parameter: name, evidence, remediation: 'Agregar el atributo Secure.',
      });
    }
    if (!a.includes('httponly')) {
      out.push({
        ruleId: 'passive.cookie-no-httponly', title: `Cookie sin HttpOnly: ${name}`,
        description: 'JavaScript puede leer la cookie; un XSS podria robarla.', severity: 'low', cwe: 'CWE-1004', owasp: A05,
        endpoint, parameter: name, evidence, remediation: 'Agregar HttpOnly si la cookie no la usa JavaScript.',
      });
    }
    if (!a.some((x) => x.startsWith('samesite'))) {
      out.push({
        ruleId: 'passive.cookie-no-samesite', title: `Cookie sin SameSite: ${name}`,
        description: 'Sin SameSite la cookie viaja en peticiones de otros sitios (riesgo CSRF).', severity: 'info',
        cwe: 'CWE-1275', owasp: A05, endpoint, parameter: name, evidence,
        remediation: 'Agregar SameSite=Lax o Strict.',
      });
    }
  }

  return out;
}
