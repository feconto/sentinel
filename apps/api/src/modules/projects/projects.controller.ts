import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { ClientIp, CurrentUser } from '../../common/current-user.decorator';
import { PageQueryDto } from '../../common/pagination';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { Roles } from '../auth/roles.decorator';
import { RolesGuard } from '../auth/roles.guard';
import type { AccessClaims } from '../auth/token.service';
import { CreateAssetDto, CreateProjectDto, CreateScopeDto, UpdateProjectDto } from './projects.dto';
import { ProjectsService } from './projects.service';

@ApiTags('projects')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard, RolesGuard)
@Controller('projects')
export class ProjectsController {
  constructor(private readonly svc: ProjectsService) {}

  @Get()
  list(@CurrentUser() user: AccessClaims, @Query() q: PageQueryDto) {
    return this.svc.list({ user }, q.page, q.pageSize);
  }

  @Post()
  @Roles('admin', 'analyst')
  create(@CurrentUser() user: AccessClaims, @ClientIp() ip: string | undefined, @Body() dto: CreateProjectDto) {
    return this.svc.create({ user, ip }, dto);
  }

  @Get(':id')
  get(@CurrentUser() user: AccessClaims, @Param('id', ParseUUIDPipe) id: string) {
    return this.svc.get({ user }, id);
  }

  @Patch(':id')
  @Roles('admin', 'analyst')
  update(
    @CurrentUser() user: AccessClaims,
    @ClientIp() ip: string | undefined,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateProjectDto,
  ) {
    return this.svc.update({ user, ip }, id, dto);
  }

  @Delete(':id')
  @Roles('admin')
  @HttpCode(204)
  remove(@CurrentUser() user: AccessClaims, @ClientIp() ip: string | undefined, @Param('id', ParseUUIDPipe) id: string) {
    return this.svc.remove({ user, ip }, id);
  }

  @Get(':id/scopes')
  scopes(@CurrentUser() user: AccessClaims, @Param('id', ParseUUIDPipe) id: string) {
    return this.svc.listScopes({ user }, id);
  }

  /** Solo admin define el alcance autorizado. */
  @Post(':id/scopes')
  @Roles('admin')
  addScope(
    @CurrentUser() user: AccessClaims,
    @ClientIp() ip: string | undefined,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: CreateScopeDto,
  ) {
    return this.svc.addScope({ user, ip }, id, dto);
  }

  @Get(':id/assets')
  assets(@CurrentUser() user: AccessClaims, @Param('id', ParseUUIDPipe) id: string, @Query() q: PageQueryDto) {
    return this.svc.listAssets({ user }, id, q.page, q.pageSize);
  }

  @Post(':id/assets')
  @Roles('admin', 'analyst')
  addAsset(
    @CurrentUser() user: AccessClaims,
    @ClientIp() ip: string | undefined,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: CreateAssetDto,
  ) {
    return this.svc.addAsset({ user, ip }, id, dto);
  }
}
