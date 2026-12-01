import { CanActivate, ExecutionContext, HttpException, HttpStatus, Injectable } from '@nestjs/common';

/**
 * Limite simple en memoria para login: N intentos por IP y por email en una ventana.
 * Un solo proceso API en el MVP. Con varias replicas, mover a Redis.
 */
export class FixedWindowLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>();
  constructor(
    private readonly max: number,
    private readonly windowMs: number,
    private readonly now: () => number = Date.now,
  ) {}

  /** true si se permite. */
  hit(key: string): boolean {
    const t = this.now();
    const e = this.hits.get(key);
    if (!e || e.resetAt <= t) {
      this.hits.set(key, { count: 1, resetAt: t + this.windowMs });
      if (this.hits.size > 10_000) this.sweep(t);
      return true;
    }
    e.count += 1;
    return e.count <= this.max;
  }

  private sweep(t: number): void {
    for (const [k, v] of this.hits) if (v.resetAt <= t) this.hits.delete(k);
  }
}

@Injectable()
export class LoginRateLimitGuard implements CanActivate {
  private readonly byIp = new FixedWindowLimiter(20, 15 * 60_000);
  private readonly byEmail = new FixedWindowLimiter(5, 15 * 60_000);

  canActivate(ctx: ExecutionContext): boolean {
    const req = ctx.switchToHttp().getRequest<{ ip?: string; body?: { email?: unknown } }>();
    const ip = req.ip ?? 'unknown';
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const okIp = this.byIp.hit(`ip:${ip}`);
    const okEmail = email ? this.byEmail.hit(`em:${email}`) : true;
    if (!okIp || !okEmail) throw new HttpException('Too many login attempts', HttpStatus.TOO_MANY_REQUESTS);
    return true;
  }
}
