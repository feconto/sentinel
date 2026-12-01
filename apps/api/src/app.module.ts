import { Module } from '@nestjs/common';
import { HealthController } from './modules/system/health.controller';
import { PrismaModule } from './infra/prisma/prisma.module';
import { AuthModule } from './modules/auth/auth.module';
import { AuditModule } from './modules/audit/audit.service';
import { ProjectsModule } from './modules/projects/projects.module';

@Module({
  imports: [PrismaModule, AuditModule, AuthModule, ProjectsModule],
  controllers: [HealthController],
})
export class AppModule {}
