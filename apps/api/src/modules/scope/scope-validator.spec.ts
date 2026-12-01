import { isBlockedIp, validateRedirectChain, validateTarget, ScopePolicy } from './scope-validator';

const PUBLIC = '93.184.216.34';
const fake = (ips: string[]) => async () => ips;
const policy: ScopePolicy = {
  allowedHostPatterns: ['example.com', '*.example.com'],
  allowPrivate: false,
  excludedPaths: ['/admin', '/logout'],
};
const reason = async (url: string, p: ScopePolicy = policy, ips = [PUBLIC]) => {
  const r = await validateTarget(url, p, fake(ips));
  return r.ok ? 'OK' : r.reason;
};

describe('validateTarget', () => {
  it('accepts public http/https targets', async () => {
    expect(await validateTarget('https://example.com/a', policy, fake([PUBLIC]))).toEqual({
      ok: true,
      host: 'example.com',
      ips: [PUBLIC],
    });
    expect(await reason('http://API.Example.COM:8080/x')).toBe('OK');
  });

  it.each(['file:///etc/passwd', 'gopher://example.com/', 'ftp://example.com/', 'data:text/plain,hi'])(
    'rejects scheme %s',
    async (u) => {
      expect(await reason(u)).toBe('scheme_not_allowed');
    },
  );

  it('rejects garbage and credentials', async () => {
    expect(await reason('not a url')).toBe('invalid_url');
    expect(await reason('https://user:pw@example.com/')).toBe('credentials_not_allowed');
    expect(await reason('https://user@example.com/')).toBe('credentials_not_allowed');
  });

  it('enforces host patterns without suffix tricks', async () => {
    expect(await reason('https://evilexample.com/')).toBe('host_not_allowed');
    expect(await reason('https://example.com.evil.com/')).toBe('host_not_allowed');
    expect(await reason('https://other.org/')).toBe('host_not_allowed');
    expect(await reason('https://a.b.example.com/')).toBe('OK');
    const wildOnly = { ...policy, allowedHostPatterns: ['*.example.com'] };
    expect(await reason('https://example.com/', wildOnly)).toBe('host_not_allowed');
    expect(await reason('https://evilexample.com/', wildOnly)).toBe('host_not_allowed');
  });

  it('rejects when ANY resolved IP is private', async () => {
    expect(await reason('https://example.com/', policy, [PUBLIC, '10.0.0.5'])).toBe('private_address');
    expect(await reason('https://example.com/', policy, ['169.254.169.254'])).toBe('private_address');
    expect(await reason('https://example.com/', policy, ['::1'])).toBe('private_address');
    expect(await reason('https://example.com/', policy, ['::ffff:127.0.0.1'])).toBe('private_address');
  });

  it('allows private IPs when allowPrivate is set', async () => {
    const lab = { ...policy, allowPrivate: true };
    expect(await reason('https://example.com/', lab, ['10.0.0.5'])).toBe('OK');
  });

  it('fails on DNS errors and empty answers', async () => {
    const boom = async () => {
      throw new Error('ENOTFOUND');
    };
    expect((await validateTarget('https://example.com/', policy, boom))).toEqual({
      ok: false,
      reason: 'dns_failure',
    });
    expect(await reason('https://example.com/', policy, [])).toBe('dns_failure');
  });

  it.each([
    'http://127.0.0.1/',
    'http://2130706433/',
    'http://0x7f.0.0.1/',
    'http://0177.0.0.1/',
    'http://017700000001/',
    'http://0x7f000001/',
    'http://[::1]/',
    'http://[::]/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:7f00:1]/',
    'http://[fe80::1]/',
    'http://[fd00::1]/',
    'http://169.254.169.254/latest/meta-data',
    'http://10.1.2.3/',
    'http://172.16.0.1/',
    'http://192.168.1.1/',
    'http://100.64.0.1/',
    'http://0.0.0.0/',
  ])('rejects IP literal %s even if the host pattern allows it', async (u) => {
    const host = new URL(u).hostname.replace(/^\[|\]$/g, '');
    const p = { ...policy, allowedHostPatterns: [host] };
    const resolver = jest.fn(fake([PUBLIC]));
    const r = await validateTarget(u, p, resolver);
    expect(r).toEqual({ ok: false, reason: 'private_address' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('literal IP is not in scope unless a pattern allows it', async () => {
    expect(await reason('http://2130706433/')).toBe('host_not_allowed');
  });

  it('allows private literal with allowPrivate', async () => {
    const p = { allowedHostPatterns: ['127.0.0.1'], allowPrivate: true };
    expect(await reason('http://0x7f.0.0.1/', p)).toBe('OK');
  });

  it('rejects excluded path prefixes (case, encoding)', async () => {
    expect(await reason('https://example.com/admin')).toBe('excluded_path');
    expect(await reason('https://example.com/ADMIN/users')).toBe('excluded_path');
    expect(await reason('https://example.com/%61dmin/x')).toBe('excluded_path');
    expect(await reason('https://example.com/a/../admin')).toBe('excluded_path');
    expect(await reason('https://example.com/public')).toBe('OK');
  });
});

describe('isBlockedIp', () => {
  it.each([
    '127.0.0.1', '127.255.255.255', '0.0.0.1', '10.0.0.1', '172.16.0.1', '172.31.255.255',
    '192.168.0.1', '169.254.169.254', '100.64.0.1', '100.127.255.255',
    '::1', '::', 'fc00::1', 'fdff::1', 'fe80::1', 'febf::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
    '::ffff:a9fe:a9fe', 'not-an-ip',
  ])('blocks %s', (ip) => {
    expect(isBlockedIp(ip)).toBe(true);
  });

  it.each([PUBLIC, '8.8.8.8', '172.15.255.255', '172.32.0.1', '100.63.255.255', '100.128.0.1',
    '2606:2800:220:1:248:1893:25c8:1946', '::ffff:93.184.216.34'])('allows %s', (ip) => {
    expect(isBlockedIp(ip)).toBe(false);
  });
});

describe('validateRedirectChain', () => {
  const resolver = async (h: string) => (h === 'internal.example.com' ? ['10.0.0.9'] : [PUBLIC]);

  it('accepts a clean chain', async () => {
    const r = await validateRedirectChain(['https://example.com/', 'https://www.example.com/x'], policy, resolver);
    expect(r.ok).toBe(true);
  });

  it('rejects a hop that resolves internally (rebinding-style)', async () => {
    expect(
      await validateRedirectChain(['https://example.com/', 'https://internal.example.com/'], policy, resolver),
    ).toEqual({ ok: false, reason: 'private_address', hop: 1 });
  });

  it('rejects redirect to metadata IP and to other scheme/host', async () => {
    const p = { ...policy, allowedHostPatterns: [...policy.allowedHostPatterns, '169.254.169.254'] };
    expect(await validateRedirectChain(['https://example.com/', 'http://169.254.169.254/'], p, resolver)).toMatchObject({
      reason: 'private_address', hop: 1,
    });
    expect(await validateRedirectChain(['https://example.com/', 'file:///etc/passwd'], policy, resolver)).toMatchObject({
      reason: 'scheme_not_allowed', hop: 1,
    });
    expect(await validateRedirectChain(['https://example.com/', 'https://evil.org/'], policy, resolver)).toMatchObject({
      reason: 'host_not_allowed', hop: 1,
    });
  });

  it('allows 5 redirects but rejects 6', async () => {
    const mk = (n: number) => Array.from({ length: n + 1 }, (_, i) => `https://example.com/${i}`);
    expect((await validateRedirectChain(mk(5), policy, resolver)).ok).toBe(true);
    expect(await validateRedirectChain(mk(6), policy, resolver)).toMatchObject({
      ok: false, reason: 'too_many_redirects',
    });
  });
});
