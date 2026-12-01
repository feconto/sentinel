import { Body, Controller, Get, HttpCode, Param, ParseUUIDPipe, Post, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { IsIn, IsOptional, IsString, MaxLength } from 'class-validator';
import { ClientIp, CurrentUser } from '../../common/current-user.decorator';
import { PageQueryDto } from '../../common/pagination';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { Roles } from '../auth/roles.decorator';
import { RolesGuard } from '../auth/roles.guard';
import type { AccessClaims } from '../auth/token.service';
import { PROFILES } from '../scanner-engines/intensity';
import { ScansService } from './scans.service';

export class StartScanDto {
  @IsString() @MaxLength(2048)
  url!: string;

  @IsOptional() @IsIn(['low', 'medium', 'high', 'aggressive', 'passive'])
  profile?: string;

  /** URL de la pagina de login, si es distinta de la URL de inicio. */
  @IsOptional() @IsString() @MaxLength(2048)
  loginUrl?: string;

  /**
   * Una linea "usuario:clave" por intento. Nunca se guarda: solo vive en memoria
   * durante este escaneo y nunca llega a logs, auditoria ni al resumen.
   */
  @IsOptional() @IsString() @MaxLength(4000)
  credentials?: string;
}

@ApiTags('scans')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard, RolesGuard)
@Controller()
export class ScansController {
  constructor(private readonly svc: ScansService) {}

  @Post('projects/:id/scans')
  @Roles('admin', 'analyst')
  @HttpCode(202)
  start(
    @CurrentUser() user: AccessClaims,
    @ClientIp() ip: string | undefined,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: StartScanDto,
  ) {
    return this.svc.start({ user, ip }, id, dto.url, dto.profile ?? 'medium', dto.loginUrl, dto.credentials);
  }

  @Get('scan-intensities')
  intensities() {
    return Object.entries(PROFILES).map(([id, p]) => ({ id, label: p.label, description: p.description, modules: p.modules, maxPages: p.maxPages, maxRequests: p.maxRequests }));
  }

  @Get('projects/:id/scans')
  list(@CurrentUser() user: AccessClaims, @Param('id', ParseUUIDPipe) id: string, @Query() q: PageQueryDto) {
    return this.svc.list({ user }, id, q.page, q.pageSize);
  }

  @Get('scans/:id')
  get(@CurrentUser() user: AccessClaims, @Param('id', ParseUUIDPipe) id: string) {
    return this.svc.get({ user }, id);
  }

  @Get('scans/:id/findings')
  findings(@CurrentUser() user: AccessClaims, @Param('id', ParseUUIDPipe) id: string, @Query() q: PageQueryDto) {
    return this.svc.findings({ user }, id, q.page, q.pageSize);
  }
}
