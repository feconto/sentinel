import { ExecutionContext, ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { JwtService } from '@nestjs/jwt';
import { randomUUID } from 'crypto';
import { RefreshTokenRecord, RefreshTokenRepo, RoleName, UserRecord, UsersRepo } from './auth.repos';
import { AuthService } from './auth.service';
import { PasswordService } from './password.service';
import { Roles } from './roles.decorator';
import { RolesGuard } from './roles.guard';
import { TokenService } from './token.service';

class MemUsers implements UsersRepo {
  list: UserRecord[] = [];
  async findByEmail(e: string) { return this.list.find((u) => u.email === e) ?? null; }
  async findById(id: string) { return this.list.find((u) => u.id === id) ?? null; }
}
class MemTokens implements RefreshTokenRepo {
  list: RefreshTokenRecord[] = [];
  async create(d: { userId: string; tokenHash: string; expiresAt: Date }) {
    this.list.push({ id: randomUUID(), revokedAt: null, ...d });
  }
  async findByHash(h: string) { return this.list.find((t) => t.tokenHash === h) ?? null; }
  async revoke(id: string, at: Date) {
    const t = this.list.find((x) => x.id === id);
    if (!t || t.revokedAt) return false;
    t.revokedAt = at;
    return true;
  }
  async revokeAllForUser(userId: string, at: Date) {
    this.list.filter((t) => t.userId === userId && !t.revokedAt).forEach((t) => (t.revokedAt = at));
  }
}

describe('auth', () => {
  let users: MemUsers;
  let repo: MemTokens;
  let svc: AuthService;
  let tokens: TokenService;

  beforeAll(async () => {
    users = new MemUsers();
    repo = new MemTokens();
    const pw = new PasswordService();
    tokens = new TokenService(new JwtService({ secret: 'x'.repeat(40) }));
    svc = new AuthService(users, repo, pw, tokens);
    users.list.push({
      id: randomUUID(),
      email: 'a@x.io',
      passwordHash: await pw.hash('correct-horse'),
      role: 'admin',
      organizationId: randomUUID(),
    });
  });

  it('login ok: access JWT + refresh stored only as sha256 hash', async () => {
    const r = await svc.login('A@x.io', 'correct-horse');
    const claims = await tokens.verifyAccess(r.accessToken);
    expect(claims.role).toBe('admin');
    expect(repo.list.some((t) => t.tokenHash === tokens.hashRefresh(r.refreshToken))).toBe(true);
    expect(repo.list.some((t) => t.tokenHash === r.refreshToken)).toBe(false);
  });

  it('bad password and unknown user give the same error', async () => {
    const e1 = await svc.login('a@x.io', 'wrong').catch((e) => e);
    const e2 = await svc.login('nobody@x.io', 'wrong').catch((e) => e);
    expect(e1).toBeInstanceOf(UnauthorizedException);
    expect(e2).toBeInstanceOf(UnauthorizedException);
    expect(e1.message).toBe(e2.message);
    expect(e1.getResponse()).toEqual(e2.getResponse());
  });

  it('refresh rotates: old token revoked, new one works', async () => {
    const a = await svc.login('a@x.io', 'correct-horse');
    const b = await svc.refresh(a.refreshToken);
    expect(b.refreshToken).not.toBe(a.refreshToken);
    expect(repo.list.find((t) => t.tokenHash === tokens.hashRefresh(a.refreshToken))?.revokedAt).not.toBeNull();
    await expect(svc.refresh(b.refreshToken)).resolves.toBeDefined();
  });

  it('reused refresh is rejected and revokes the user tokens', async () => {
    const a = await svc.login('a@x.io', 'correct-horse');
    const b = await svc.refresh(a.refreshToken);
    await expect(svc.refresh(a.refreshToken)).rejects.toBeInstanceOf(UnauthorizedException);
    await expect(svc.refresh(b.refreshToken)).rejects.toBeInstanceOf(UnauthorizedException);
  });

  it('logout revokes; expired and unknown tokens rejected', async () => {
    const a = await svc.login('a@x.io', 'correct-horse');
    await svc.logout(a.refreshToken);
    await expect(svc.refresh(a.refreshToken)).rejects.toBeInstanceOf(UnauthorizedException);
    await expect(svc.refresh('nope')).rejects.toBeInstanceOf(UnauthorizedException);
    const c = await svc.login('a@x.io', 'correct-horse');
    repo.list.find((t) => t.tokenHash === tokens.hashRefresh(c.refreshToken))!.expiresAt = new Date(0);
    await expect(svc.refresh(c.refreshToken)).rejects.toBeInstanceOf(UnauthorizedException);
  });

  describe('RolesGuard', () => {
    class Ctl {
      @Roles('admin', 'analyst')
      write() {}
      open() {}
    }
    const guard = new RolesGuard(new Reflector());
    const ctx = (handler: () => void, role?: RoleName) =>
      ({
        getHandler: () => handler,
        getClass: () => Ctl,
        switchToHttp: () => ({ getRequest: () => ({ user: role ? { role } : undefined }) }),
      }) as unknown as ExecutionContext;

    it('allows listed role, denies others, allows unannotated', () => {
      expect(guard.canActivate(ctx(Ctl.prototype.write, 'analyst'))).toBe(true);
      expect(() => guard.canActivate(ctx(Ctl.prototype.write, 'viewer'))).toThrow(ForbiddenException);
      expect(() => guard.canActivate(ctx(Ctl.prototype.write))).toThrow(ForbiddenException);
      expect(guard.canActivate(ctx(Ctl.prototype.open, 'viewer'))).toBe(true);
    });
  });
});
