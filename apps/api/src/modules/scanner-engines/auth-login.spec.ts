import { attemptLogin, CookieJar, findLoginForm, parseCredentials } from './auth-login';
import type { HttpClient, HttpRequest, HttpResult } from './http-client';

describe('parseCredentials', () => {
  it('parses lines, ignores blanks, comments and malformed lines, caps at 10', () => {
    const text = '# comment\nadmin:password1\n\njuan:pass123\nbadline\nnoColonHere:\n:nouser\n' + Array.from({ length: 15 }, (_, i) => `u${i}:p${i}`).join('\n');
    const cred = parseCredentials(text);
    expect(cred[0]).toEqual({ username: 'admin', password: 'password1' });
    expect(cred[1]).toEqual({ username: 'juan', password: 'pass123' });
    expect(cred).toHaveLength(10);
  });
});

describe('findLoginForm', () => {
  it('finds username and password fields, hidden CSRF token and submit button (DVWA-like)', () => {
    const html = `<form action="login.php" method="post">
      <input type="text" name="username">
      <input type="password" name="password">
      <input type="hidden" name="user_token" value="abc123">
      <input type="submit" name="Login" value="Login">
    </form>`;
    const f = findLoginForm(html, 'http://x/login.php');
    expect(f).toEqual({
      action: 'http://x/login.php', method: 'post', usernameField: 'username', passwordField: 'password',
      hiddenFields: { user_token: 'abc123' }, submitField: { name: 'Login', value: 'Login' },
    });
  });

  it('handles single-quoted attributes, exactly as real DVWA renders the hidden token', () => {
    const html = `<form action="login.php" method="post">
      <input type="text" class="loginInput" size="20" name="username">
      <input type="password" class="loginInput" AUTOCOMPLETE="off" size="20" name="password">
      <input type="submit" value="Login" name="Login">
      <input type='hidden' name='user_token' value='5e47d99e2724f64f3b6a0396548cc358' />
    </form>`;
    const f = findLoginForm(html, 'http://127.0.0.1:4280/login.php');
    expect(f?.hiddenFields).toEqual({ user_token: '5e47d99e2724f64f3b6a0396548cc358' });
  });

  it('returns null when there is no password field', () => {
    expect(findLoginForm('<form><input name="q"></form>', 'http://x/')).toBeNull();
  });
});

describe('CookieJar', () => {
  it('absorbs Set-Cookie and replays as Cookie', () => {
    const jar = new CookieJar();
    jar.absorb({ url: 'x', status: 200, body: '', headers: { 'set-cookie': ['security=low; path=/', 'PHPSESSID=abc; HttpOnly'] } });
    expect(jar.apply().cookie).toBe('security=low; PHPSESSID=abc');
  });
});

/**
 * Simula DVWA de verdad: el POST a login.php SIEMPRE responde 302 a index.php,
 * acierte o no la clave (DVWA no distingue en el propio submit). La unica prueba
 * real de exito es visitar una pagina protegida (index.php) y ver si pide login.
 * Cada GET a login.php emite un token nuevo; un token usado o viejo se rechaza.
 */
function dvwaLikeHttp(correct: { user: string; pass: string }): HttpClient {
  let session = '';
  let currentToken = '';
  let n = 0;
  return async (req: HttpRequest): Promise<HttpResult> => {
    if (req.url.includes('login.php') && !req.method) {
      currentToken = `tok-${++n}`;
      const form = `<form action="login.php" method="post"><input name="username"><input type="password" name="password"><input type="hidden" name="user_token" value="${currentToken}"><input type="submit" name="Login" value="Login"></form>`;
      return { url: req.url, status: 200, headers: {}, body: form };
    }
    if (req.url.includes('login.php') && req.method === 'POST') {
      const p = new URLSearchParams(req.body ?? '');
      const tokOk = p.get('user_token') === currentToken;
      currentToken = ''; // el token se consume al postear, acierte o no
      if (p.get('Login') !== 'Login' || !tokOk) {
        return { url: req.url, status: 200, headers: {}, body: '<form action="login.php" method="post"><input name="username"><input type="password" name="password"></form><p>Login failed</p>' };
      }
      // DVWA real: siempre 302, sin importar si la clave es correcta.
      session = p.get('username') === correct.user && p.get('password') === correct.pass ? 'authenticated' : '';
      return { url: req.url, status: 302, headers: { location: 'index.php' }, body: '' };
    }
    if (req.url.includes('index.php')) {
      // DVWA real: sin sesion valida, index.php REDIRIGE (302) a login.php con cuerpo vacio,
      // no muestra el formulario directamente. Un cuerpo vacio nunca debe leerse como exito.
      return session === 'authenticated'
        ? { url: req.url, status: 200, headers: {}, body: '<p>Welcome <a href="logout.php">Logout</a></p>' }
        : { url: req.url, status: 302, headers: { location: 'login.php' }, body: '' };
    }
    throw new Error(`unexpected ${req.url}`);
  };
}

describe('attemptLogin', () => {
  it('fails with the wrong credential then succeeds with the right one, confirmed on the protected page', async () => {
    const http = dvwaLikeHttp({ user: 'admin', pass: 'password' });
    const r = await attemptLogin(
      http,
      'http://x/login.php',
      [
        { username: 'admin', password: 'wrong' },
        { username: 'admin', password: 'password' },
      ],
      'http://x/index.php',
    );
    expect(r.ok).toBe(true);
    expect(r.username).toBe('admin');
  });

  it('reports all_credentials_failed when none work, even though the submit itself always answers 302', async () => {
    const http = dvwaLikeHttp({ user: 'admin', pass: 'password' });
    const r = await attemptLogin(http, 'http://x/login.php', [{ username: 'admin', password: 'nope' }], 'http://x/index.php');
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('all_credentials_failed');
  });

  it('never treats an empty 302-back-to-login body as success (DVWA session rejection)', async () => {
    const http = dvwaLikeHttp({ user: 'admin', pass: 'password' });
    // 3 intentos, los dos primeros equivocados: reproduce el caso real donde una sesion
    // previa rechazada deja index.php respondiendo 302 vacio incluso para el intento bueno,
    // si el jar de ese intento no quedo realmente autenticado en el servidor.
    const r = await attemptLogin(
      http,
      'http://x/login.php',
      [
        { username: 'admin', password: 'wrong1' },
        { username: 'admin', password: 'wrong2' },
        { username: 'admin', password: 'password' },
      ],
      'http://x/index.php',
    );
    expect(r.ok).toBe(true);
    expect(r.username).toBe('admin');
  });

  it('reports no_form when the page has no login form', async () => {
    const http: HttpClient = async (req) => ({ url: req.url, status: 200, headers: {}, body: '<p>no form here</p>' });
    const r = await attemptLogin(http, 'http://x/', [{ username: 'a', password: 'b' }]);
    expect(r.reason).toBe('no_form');
  });

  it('fetches a fresh login page per attempt (DVWA invalidates the CSRF token after each submit)', async () => {
    const http = dvwaLikeHttp({ user: 'admin', pass: 'password' });
    const log: string[] = [];
    const spy: HttpClient = async (req) => {
      log.push(`${req.method ?? 'GET'} ${req.url}`);
      return http(req);
    };
    await attemptLogin(
      spy,
      'http://x/login.php',
      [
        { username: 'admin', password: 'wrong' },
        { username: 'admin', password: 'password' },
      ],
      'http://x/index.php',
    );
    const getCount = log.filter((l) => l.startsWith('GET http://x/login.php')).length;
    expect(getCount).toBe(2); // una pagina fresca de login por intento (2 intentos)
  });
});
