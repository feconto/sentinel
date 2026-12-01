import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { ProjectsModule } from '../projects/projects.module';
import { WebAuditEngine } from '../scanner-engines/web-audit.engine';
import { ScansController } from './scans.controller';
import { ScansService } from './scans.service';

@Module({
  imports: [AuthModule, ProjectsModule],
  controllers: [ScansController],
  providers: [ScansService, WebAuditEngine],
})
export class ScansModule {}
