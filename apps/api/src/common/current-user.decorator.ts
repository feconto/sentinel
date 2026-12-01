import { createParamDecorator, ExecutionContext, UnauthorizedException } from '@nestjs/common';
import type { AccessClaims } from '../modules/auth/token.service';

/** Usuario autenticado (lo pone JwtAuthGuard). */
export const CurrentUser = createParamDecorator((_: unknown, ctx: ExecutionContext): AccessClaims => {
  const user = ctx.switchToHttp().getRequest<{ user?: AccessClaims }>().user;
  if (!user) throw new UnauthorizedException();
  return user;
});

/** IP del cliente para auditoria. */
export const ClientIp = createParamDecorator((_: unknown, ctx: ExecutionContext): string | undefined => {
  return ctx.switchToHttp().getRequest<{ ip?: string }>().ip;
});
