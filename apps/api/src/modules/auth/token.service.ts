import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { createHash, randomBytes } from 'crypto';
import { RoleName } from './auth.repos';

export interface AccessClaims {
  sub: string;
  role: RoleName;
  org: string;
}

export const ACCESS_TTL = '15m';
export const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000;

@Injectable()
export class TokenService {
  constructor(private readonly jwt: JwtService) {}

  signAccess(claims: AccessClaims): Promise<string> {
    return this.jwt.signAsync({ ...claims }, { expiresIn: ACCESS_TTL });
  }

  async verifyAccess(token: string): Promise<AccessClaims> {
    try {
      const p = await this.jwt.verifyAsync<AccessClaims>(token);
      if (!p.sub || !p.role) throw new Error('bad claims');
      return { sub: p.sub, role: p.role, org: p.org };
    } catch {
      throw new UnauthorizedException();
    }
  }

  /** Opaque refresh token (32 random bytes, base64url). Only the sha256 hash is stored. */
  generateRefresh(now: Date = new Date()): { token: string; hash: string; expiresAt: Date } {
    const token = randomBytes(32).toString('base64url');
    return { token, hash: this.hashRefresh(token), expiresAt: new Date(now.getTime() + REFRESH_TTL_MS) };
  }

  hashRefresh(token: string): string {
    return createHash('sha256').update(token).digest('hex');
  }
}
