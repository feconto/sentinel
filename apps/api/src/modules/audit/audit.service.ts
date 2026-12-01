import { Global, Injectable, Logger, Module } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../infra/prisma/prisma.service';

export interface AuditEntry {
  actorId?: string;
  action: string;
  entity: string;
  entityId?: string;
  ip?: string;
  /** Nunca incluir secretos aqui. */
  metadata?: Record<string, unknown>;
}

export abstract class AuditSink {
  abstract record(entry: AuditEntry): Promise<void>;
}

@Injectable()
export class PrismaAuditSink extends AuditSink {
  private readonly log = new Logger('Audit');
  constructor(private readonly prisma: PrismaService) {
    super();
  }

  async record(e: AuditEntry): Promise<void> {
    try {
      await this.prisma.auditLog.create({
        data: {
          actorId: e.actorId ?? null,
          action: e.action,
          entity: e.entity,
          entityId: e.entityId ?? null,
          ip: e.ip ?? null,
          metadata: (e.metadata ?? undefined) as Prisma.InputJsonValue | undefined,
        },
      });
    } catch (err) {
      // La auditoria no debe tumbar la operacion, pero el fallo queda visible.
      this.log.error(`audit write failed for ${e.action}: ${(err as Error).message}`);
    }
  }
}

@Global()
@Module({
  providers: [{ provide: AuditSink, useClass: PrismaAuditSink }],
  exports: [AuditSink],
})
export class AuditModule {}
