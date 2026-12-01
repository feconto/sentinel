import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { RoleName } from './auth.repos';
import { ROLES_KEY } from './roles.decorator';

/** Use after JwtAuthGuard. Endpoints without @Roles are allowed for any authenticated user. */
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(ctx: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<RoleName[] | undefined>(ROLES_KEY, [
      ctx.getHandler(),
      ctx.getClass(),
    ]);
    if (!required || required.length === 0) return true;
    const user = ctx.switchToHttp().getRequest<{ user?: { role?: RoleName } }>().user;
    if (!user?.role || !required.includes(user.role)) throw new ForbiddenException();
    return true;
  }
}
