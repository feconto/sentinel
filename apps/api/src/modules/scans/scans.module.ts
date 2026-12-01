import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { ProjectsModule } from '../projects/projects.module';
import { PassiveHttpEngine } from '../scanner-engines/passive-http.engine';
import { ScansController } from './scans.controller';
import { ScansService } from './scans.service';

@Module({
  imports: [AuthModule, ProjectsModule],
  controllers: [ScansController],
  providers: [ScansService, PassiveHttpEngine],
})
export class ScansModule {}
