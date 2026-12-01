export type RoleName = 'admin' | 'analyst' | 'viewer';

export interface UserRecord {
  id: string;
  email: string;
  passwordHash: string;
  role: RoleName;
  organizationId: string;
}

export interface RefreshTokenRecord {
  id: string;
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  revokedAt: Date | null;
}

export interface UsersRepo {
  findByEmail(email: string): Promise<UserRecord | null>;
  findById(id: string): Promise<UserRecord | null>;
}

export interface RefreshTokenRepo {
  create(data: { userId: string; tokenHash: string; expiresAt: Date }): Promise<void>;
  findByHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  /** Revokes only if not yet revoked. Returns true when this call performed the revocation (atomic). */
  revoke(id: string, at: Date): Promise<boolean>;
  revokeAllForUser(userId: string, at: Date): Promise<void>;
}

export const USERS_REPO = Symbol('USERS_REPO');
export const REFRESH_TOKEN_REPO = Symbol('REFRESH_TOKEN_REPO');
