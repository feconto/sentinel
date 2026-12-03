import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { ProjectsModule } from '../projects/projects.module';
import { WebAuditEngine } from '../scanner-engines/web-audit.engine';
import { NucleiEngine } from '../scanner-engines/nuclei.engine';
import { DalfoxEngine } from '../scanner-engines/dalfox.engine';
import { SqlmapEngine } from '../scanner-engines/sqlmap.engine';
import { ZapEngine } from '../scanner-engines/zap.engine';
import { ScansController } from './scans.controller';
import { ScansService } from './scans.service';

@Module({
  imports: [AuthModule, ProjectsModule],
  controllers: [ScansController],
  providers: [ScansService, WebAuditEngine, NucleiEngine, DalfoxEngine, SqlmapEngine, ZapEngine],
})
export class ScansModule {}
