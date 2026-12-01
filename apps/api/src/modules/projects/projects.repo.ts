import { Injectable } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../infra/prisma/prisma.service';

export interface ProjectRow {
  id: string;
  name: string;
  description: string | null;
  environment: string;
  status: 'active' | 'inactive';
  ownerId: string;
  organizationId: string;
  excludedPaths: string[];
  createdAt: Date;
  updatedAt: Date;
}
export interface ScopeRow {
  id: string;
  projectId: string;
  hostPattern: string;
  allowPrivate: boolean;
  createdAt: Date;
}
export interface AssetRow {
  id: string;
  projectId: string;
  baseUrl: string;
  host: string;
  createdAt: Date;
}

export interface NewProject {
  name: string;
  description?: string;
  environment: string;
  excludedPaths: string[];
  ownerId: string;
  organizationId: string;
}
export type ProjectPatch = Partial<Pick<ProjectRow, 'name' | 'description' | 'environment' | 'status' | 'excludedPaths'>>;

/** Todas las consultas filtran por organizacion y excluyen borrados logicos. */
export abstract class ProjectsRepo {
  abstract list(orgId: string, skip: number, take: number): Promise<{ items: ProjectRow[]; total: number }>;
  abstract find(orgId: string, id: string): Promise<ProjectRow | null>;
  abstract nameTaken(orgId: string, name: string, exceptId?: string): Promise<boolean>;
  abstract create(p: NewProject): Promise<ProjectRow>;
  abstract update(id: string, patch: ProjectPatch): Promise<ProjectRow>;
  abstract softDelete(id: string): Promise<void>;
  abstract listScopes(projectId: string): Promise<ScopeRow[]>;
  abstract addScope(projectId: string, hostPattern: string, allowPrivate: boolean): Promise<ScopeRow>;
  abstract listAssets(projectId: string, skip: number, take: number): Promise<{ items: AssetRow[]; total: number }>;
  abstract assetExists(projectId: string, baseUrl: string): Promise<boolean>;
  abstract addAsset(projectId: string, baseUrl: string, host: string): Promise<AssetRow>;
}

type DbProject = Prisma.ProjectGetPayload<object>;
const toProject = (p: DbProject): ProjectRow => ({
  id: p.id,
  name: p.name,
  description: p.description,
  environment: p.environment,
  status: p.status,
  ownerId: p.ownerId,
  organizationId: p.organizationId,
  excludedPaths: Array.isArray(p.excludedPaths) ? (p.excludedPaths as string[]) : [],
  createdAt: p.createdAt,
  updatedAt: p.updatedAt,
});

@Injectable()
export class PrismaProjectsRepo extends ProjectsRepo {
  constructor(private readonly db: PrismaService) {
    super();
  }

  async list(orgId: string, skip: number, take: number) {
    const where = { organizationId: orgId, deletedAt: null };
    const [rows, total] = await this.db.$transaction([
      this.db.project.findMany({ where, skip, take, orderBy: { createdAt: 'desc' } }),
      this.db.project.count({ where }),
    ]);
    return { items: rows.map(toProject), total };
  }
  async find(orgId: string, id: string) {
    const p = await this.db.project.findFirst({ where: { id, organizationId: orgId, deletedAt: null } });
    return p ? toProject(p) : null;
  }
  async nameTaken(orgId: string, name: string, exceptId?: string) {
    const n = await this.db.project.count({
      where: { organizationId: orgId, name, ...(exceptId ? { NOT: { id: exceptId } } : {}) },
    });
    return n > 0;
  }
  async create(p: NewProject) {
    return toProject(await this.db.project.create({ data: p }));
  }
  async update(id: string, patch: ProjectPatch) {
    return toProject(await this.db.project.update({ where: { id }, data: patch }));
  }
  async softDelete(id: string) {
    await this.db.project.update({ where: { id }, data: { deletedAt: new Date(), status: 'inactive' } });
  }
  listScopes(projectId: string) {
    return this.db.authorizedScope.findMany({ where: { projectId }, orderBy: { createdAt: 'asc' } });
  }
  addScope(projectId: string, hostPattern: string, allowPrivate: boolean) {
    return this.db.authorizedScope.create({ data: { projectId, hostPattern, allowPrivate } });
  }
  async listAssets(projectId: string, skip: number, take: number) {
    const where = { projectId };
    const [items, total] = await this.db.$transaction([
      this.db.projectAsset.findMany({ where, skip, take, orderBy: { createdAt: 'desc' } }),
      this.db.projectAsset.count({ where }),
    ]);
    return { items, total };
  }
  async assetExists(projectId: string, baseUrl: string) {
    return (await this.db.projectAsset.count({ where: { projectId, baseUrl } })) > 0;
  }
  addAsset(projectId: string, baseUrl: string, host: string) {
    return this.db.projectAsset.create({ data: { projectId, baseUrl, host } });
  }
}
