import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { ProjectsController } from './projects.controller';
import { PrismaProjectsRepo, ProjectsRepo } from './projects.repo';
import { ProjectsService } from './projects.service';

@Module({
  imports: [AuthModule],
  controllers: [ProjectsController],
  providers: [ProjectsService, { provide: ProjectsRepo, useClass: PrismaProjectsRepo }],
  exports: [ProjectsService],
})
export class ProjectsModule {}
