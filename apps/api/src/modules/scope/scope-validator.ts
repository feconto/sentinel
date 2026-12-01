import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { URL } from 'node:url';
import { isBlockedIp } from './ip-ranges';

export type ScopeRejectReason =
  | 'invalid_url'
  | 'scheme_not_allowed'
  | 'credentials_not_allowed'
  | 'host_not_allowed'
  | 'dns_failure'
  | 'private_address'
  | 'excluded_path'
  | 'too_many_redirects';

export interface ScopePolicy {
  allowedHostPatterns: string[];
  allowPrivate: boolean;
  excludedPaths?: string[];
}

export type Resolver = (host: string) => Promise<string[]>;

export type ScopeResult =
  | { ok: true; host: string; ips: string[] }
  | { ok: false; reason: ScopeRejectReason };

export type RedirectChainResult =
  | { ok: true; results: Array<{ host: string; ips: string[] }> }
  | { ok: false; reason: ScopeRejectReason; hop: number };

export const MAX_REDIRECTS = 5;

const defaultResolver: Resolver = async (host) =>
  (await lookup(host, { all: true, verbatim: true })).map((r) => r.address);

export { isBlockedIp };

/** Exact match, or '*.example.com' which matches subdomains only (not the apex). */
function hostMatches(host: string, pattern: string): boolean {
  const p = pattern.trim().toLowerCase().replace(/\.$/, '');
  if (!p) return false;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // ".example.com"
    return host.length > suffix.length && host.endsWith(suffix);
  }
  return host === p;
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function pathExcluded(pathname: string, excluded: string[]): boolean {
  const candidates = new Set([pathname.toLowerCase(), safeDecode(pathname).toLowerCase()]);
  return excluded.some((raw) => {
    const prefix = raw.trim().toLowerCase();
    if (!prefix) return false;
    const norm = prefix.startsWith('/') ? prefix : `/${prefix}`;
    return [...candidates].some((c) => c.startsWith(norm));
  });
}

export async function validateTarget(
  url: string,
  policy: ScopePolicy,
  resolver: Resolver = defaultResolver,
): Promise<ScopeResult> {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return { ok: false, reason: 'invalid_url' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, reason: 'scheme_not_allowed' };
  }
  if (u.username || u.password) return { ok: false, reason: 'credentials_not_allowed' };

  // WHATWG URL already canonicalises decimal/octal/hex IPv4 literals to dotted form
  // and IPv4-mapped IPv6 to hex groups, so the checks below see the real address.
  let host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (!host) return { ok: false, reason: 'invalid_url' };

  if (!policy.allowedHostPatterns.some((p) => hostMatches(host, p))) {
    return { ok: false, reason: 'host_not_allowed' };
  }
  if (policy.excludedPaths?.length && pathExcluded(u.pathname, policy.excludedPaths)) {
    return { ok: false, reason: 'excluded_path' };
  }

  let ips: string[];
  if (isIP(host)) {
    ips = [host];
  } else {
    try {
      ips = await resolver(host);
    } catch {
      return { ok: false, reason: 'dns_failure' };
    }
    if (!Array.isArray(ips) || ips.length === 0) return { ok: false, reason: 'dns_failure' };
  }

  if (!policy.allowPrivate && ips.some((ip) => isBlockedIp(ip))) {
    return { ok: false, reason: 'private_address' };
  }
  return { ok: true, host, ips };
}

/**
 * Validates an already-followed redirect chain: urls[0] is the initial URL and
 * each following entry is a redirect target. More than MAX_REDIRECTS hops is rejected.
 */
export async function validateRedirectChain(
  urls: string[],
  policy: ScopePolicy,
  resolver: Resolver = defaultResolver,
): Promise<RedirectChainResult> {
  if (urls.length === 0) return { ok: false, reason: 'invalid_url', hop: 0 };
  if (urls.length - 1 > MAX_REDIRECTS) {
    return { ok: false, reason: 'too_many_redirects', hop: MAX_REDIRECTS + 1 };
  }
  const results: Array<{ host: string; ips: string[] }> = [];
  for (let i = 0; i < urls.length; i++) {
    const r = await validateTarget(urls[i], policy, resolver);
    if (!r.ok) return { ok: false, reason: r.reason, hop: i };
    results.push({ host: r.host, ips: r.ips });
  }
  return { ok: true, results };
}
