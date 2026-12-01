import { Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import { REFRESH_TOKEN_REPO, RefreshTokenRepo, USERS_REPO, UserRecord, UsersRepo } from './auth.repos';
import { PasswordService } from './password.service';
import { TokenService } from './token.service';

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
}

@Injectable()
export class AuthService {
  private dummyHash?: Promise<string>;

  constructor(
    @Inject(USERS_REPO) private readonly users: UsersRepo,
    @Inject(REFRESH_TOKEN_REPO) private readonly refreshRepo: RefreshTokenRepo,
    private readonly passwords: PasswordService,
    private readonly tokens: TokenService,
  ) {}

  async login(email: string, password: string): Promise<TokenPair> {
    const user = await this.users.findByEmail(email.trim().toLowerCase());
    // Always run a verify so unknown users cost the same as bad passwords.
    const hash = user?.passwordHash ?? (await this.getDummyHash());
    const ok = await this.passwords.verify(hash, password);
    if (!user || !ok) throw new UnauthorizedException('Invalid credentials');
    return this.issue(user);
  }

  async refresh(refreshToken: string): Promise<TokenPair> {
    const rec = await this.refreshRepo.findByHash(this.tokens.hashRefresh(refreshToken));
    if (!rec) throw new UnauthorizedException('Invalid refresh token');
    const now = new Date();
    if (rec.revokedAt) {
      // Reuse of a rotated/revoked token: assume theft, revoke all of the user's tokens.
      await this.refreshRepo.revokeAllForUser(rec.userId, now);
      throw new UnauthorizedException('Invalid refresh token');
    }
    if (rec.expiresAt.getTime() <= now.getTime()) throw new UnauthorizedException('Invalid refresh token');
    // Atomic: only one concurrent caller wins the rotation.
    if (!(await this.refreshRepo.revoke(rec.id, now))) {
      await this.refreshRepo.revokeAllForUser(rec.userId, now);
      throw new UnauthorizedException('Invalid refresh token');
    }
    const user = await this.users.findById(rec.userId);
    if (!user) throw new UnauthorizedException('Invalid refresh token');
    return this.issue(user);
  }

  async logout(refreshToken: string): Promise<void> {
    const rec = await this.refreshRepo.findByHash(this.tokens.hashRefresh(refreshToken));
    if (rec && !rec.revokedAt) await this.refreshRepo.revoke(rec.id, new Date());
  }

  private async issue(user: UserRecord): Promise<TokenPair> {
    const accessToken = await this.tokens.signAccess({ sub: user.id, role: user.role, org: user.organizationId });
    const r = this.tokens.generateRefresh();
    await this.refreshRepo.create({ userId: user.id, tokenHash: r.hash, expiresAt: r.expiresAt });
    return { accessToken, refreshToken: r.token, tokenType: 'Bearer', expiresIn: 900 };
  }

  private getDummyHash(): Promise<string> {
    return (this.dummyHash ??= this.passwords.hash('dummy-password-for-timing'));
  }
}
