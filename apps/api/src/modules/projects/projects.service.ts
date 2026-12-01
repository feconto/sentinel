import {
  BadRequestException,
  ConflictException,
  Inject,
  Injectable,
  NotFoundException,
  Optional,
  UnprocessableEntityException,
} from '@nestjs/common';
import { Page } from '../../common/pagination';
import { AuditSink } from '../audit/audit.service';
import type { AccessClaims } from '../auth/token.service';
import { Resolver, validateTarget } from '../scope';
import { CreateAssetDto, CreateProjectDto, CreateScopeDto, UpdateProjectDto } from './projects.dto';
import { AssetRow, ProjectRow, ProjectsRepo, ScopeRow } from './projects.repo';

export const SCOPE_RESOLVER = Symbol('SCOPE_RESOLVER');

interface Ctx {
  user: AccessClaims;
  ip?: string;
}

@Injectable()
export class ProjectsService {
  constructor(
    private readonly repo: ProjectsRepo,
    private readonly audit: AuditSink,
    @Optional() @Inject(SCOPE_RESOLVER) private readonly resolver?: Resolver,
  ) {}

  async list(ctx: Ctx, page: number, pageSize: number): Promise<Page<ProjectRow>> {
    const { items, total } = await this.repo.list(ctx.user.org, (page - 1) * pageSize, pageSize);
    return { items, total, page, pageSize };
  }

  async get(ctx: Ctx, id: string): Promise<ProjectRow> {
    const p = await this.repo.find(ctx.user.org, id);
    if (!p) throw new NotFoundException('project not found');
    return p;
  }

  async create(ctx: Ctx, dto: CreateProjectDto): Promise<ProjectRow> {
    const name = dto.name.trim();
    if (await this.repo.nameTaken(ctx.user.org, name)) throw new ConflictException('project name already used');
    const p = await this.repo.create({
      name,
      description: dto.description,
      environment: dto.environment,
      excludedPaths: dto.excludedPaths ?? [],
      ownerId: ctx.user.sub,
      organizationId: ctx.user.org,
    });
    await this.audit.record({ actorId: ctx.user.sub, action: 'project.create', entity: 'project', entityId: p.id, ip: ctx.ip });
    return p;
  }

  async update(ctx: Ctx, id: string, dto: UpdateProjectDto): Promise<ProjectRow> {
    await this.get(ctx, id);
    const name = dto.name?.trim();
    if (name && (await this.repo.nameTaken(ctx.user.org, name, id))) throw new ConflictException('project name already used');
    const p = await this.repo.update(id, { ...dto, ...(name ? { name } : {}) });
    await this.audit.record({
      actorId: ctx.user.sub,
      action: 'project.update',
      entity: 'project',
      entityId: id,
      ip: ctx.ip,
      metadata: { fields: Object.keys(dto) },
    });
    return p;
  }

  async remove(ctx: Ctx, id: string): Promise<void> {
    await this.get(ctx, id);
    await this.repo.softDelete(id);
    await this.audit.record({ actorId: ctx.user.sub, action: 'project.delete', entity: 'project', entityId: id, ip: ctx.ip });
  }

  async listScopes(ctx: Ctx, id: string): Promise<ScopeRow[]> {
    await this.get(ctx, id);
    return this.repo.listScopes(id);
  }

  async addScope(ctx: Ctx, id: string, dto: CreateScopeDto): Promise<ScopeRow> {
    await this.get(ctx, id);
    const pattern = dto.hostPattern.trim().toLowerCase().replace(/\.$/, '');
    if (pattern === '*' || pattern.startsWith('*.') && pattern.split('.').length < 3) {
      throw new BadRequestException('wildcard too broad');
    }
    const s = await this.repo.addScope(id, pattern, dto.allowPrivate ?? false);
    await this.audit.record({
      actorId: ctx.user.sub,
      action: 'scope.create',
      entity: 'authorized_scope',
      entityId: s.id,
      ip: ctx.ip,
      metadata: { projectId: id, hostPattern: pattern, allowPrivate: s.allowPrivate },
    });
    return s;
  }

  async listAssets(ctx: Ctx, id: string, page: number, pageSize: number): Promise<Page<AssetRow>> {
    await this.get(ctx, id);
    const { items, total } = await this.repo.listAssets(id, (page - 1) * pageSize, pageSize);
    return { items, total, page, pageSize };
  }

  /** Un activo solo se registra si pasa el validador de alcance de algun scope del proyecto. */
  async addAsset(ctx: Ctx, id: string, dto: CreateAssetDto): Promise<AssetRow> {
    const project = await this.get(ctx, id);
    if (project.status !== 'active') throw new UnprocessableEntityException('project is not active');
    const scopes = await this.repo.listScopes(id);
    if (scopes.length === 0) throw new UnprocessableEntityException('project has no authorized scope');

    let lastReason = 'host_not_allowed';
    let accepted: { host: string } | null = null;
    for (const s of scopes) {
      const r = await validateTarget(
        dto.baseUrl,
        { allowedHostPatterns: [s.hostPattern], allowPrivate: s.allowPrivate, excludedPaths: project.excludedPaths },
        this.resolver,
      );
      if (r.ok) {
        accepted = r;
        break;
      }
      lastReason = r.reason;
    }
    if (!accepted) {
      await this.audit.record({
        actorId: ctx.user.sub,
        action: 'asset.rejected',
        entity: 'project',
        entityId: id,
        ip: ctx.ip,
        metadata: { reason: lastReason },
      });
      throw new UnprocessableEntityException({ code: 'scope_rejected', reason: lastReason });
    }

    const u = new URL(dto.baseUrl);
    const baseUrl = `${u.protocol}//${u.host}${u.pathname}`.toLowerCase();
    if (await this.repo.assetExists(id, baseUrl)) throw new ConflictException('asset already registered');
    const a = await this.repo.addAsset(id, baseUrl, accepted.host);
    await this.audit.record({
      actorId: ctx.user.sub,
      action: 'asset.create',
      entity: 'project_asset',
      entityId: a.id,
      ip: ctx.ip,
      metadata: { projectId: id, host: a.host },
    });
    return a;
  }
}
