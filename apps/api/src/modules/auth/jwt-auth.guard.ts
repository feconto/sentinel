import { CanActivate, ExecutionContext, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { PrismaService } from '../../infra/prisma/prisma.service';
import { AccessClaims, TokenService } from './token.service';

/**
 * AUTH_MODE=local (por defecto): herramienta de un solo usuario en 127.0.0.1, sin login.
 *   Toda peticion actua como el primer admin de la base.
 * AUTH_MODE=jwt: exige Bearer token (multiusuario).
 */
@Injectable()
export class JwtAuthGuard implements CanActivate {
  private readonly log = new Logger('Auth');
  private localUser?: AccessClaims;

  constructor(
    private readonly tokens: TokenService,
    private readonly db: PrismaService,
  ) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const req = ctx.switchToHttp().getRequest<{ headers: Record<string, string | undefined>; user?: AccessClaims }>();
    if ((process.env.AUTH_MODE ?? 'local') === 'local') {
      req.user = await this.resolveLocalUser();
      return true;
    }
    const header = req.headers['authorization'];
    const [scheme, token] = header?.split(' ') ?? [];
    if (scheme !== 'Bearer' || !token) throw new UnauthorizedException();
    req.user = await this.tokens.verifyAccess(token);
    return true;
  }

  private async resolveLocalUser(): Promise<AccessClaims> {
    if (this.localUser) return this.localUser;
    const u = await this.db.user.findFirst({ where: { role: 'admin' }, orderBy: { createdAt: 'asc' } });
    if (!u) throw new UnauthorizedException('local mode: no admin user; run the seed');
    this.localUser = { sub: u.id, role: 'admin', org: u.organizationId };
    this.log.log('AUTH_MODE=local: requests act as the local admin');
    return this.localUser;
  }
}
