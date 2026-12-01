import { ConflictException, NotFoundException, UnprocessableEntityException } from '@nestjs/common';
import { AuditEntry, AuditSink } from '../audit/audit.service';
import { AccessClaims } from '../auth/token.service';
import { AssetRow, NewProject, ProjectPatch, ProjectRow, ProjectsRepo, ScopeRow } from './projects.repo';
import { ProjectsService } from './projects.service';

class MemRepo extends ProjectsRepo {
  projects: (ProjectRow & { deleted?: boolean })[] = [];
  scopes: ScopeRow[] = [];
  assets: AssetRow[] = [];
  private n = 0;
  private id = () => `00000000-0000-4000-8000-${String(++this.n).padStart(12, '0')}`;

  async list(org: string, skip: number, take: number) {
    const all = this.projects.filter((p) => p.organizationId === org && !p.deleted);
    return { items: all.slice(skip, skip + take), total: all.length };
  }
  async find(org: string, id: string) {
    return this.projects.find((p) => p.id === id && p.organizationId === org && !p.deleted) ?? null;
  }
  async nameTaken(org: string, name: string, except?: string) {
    return this.projects.some((p) => p.organizationId === org && p.name === name && p.id !== except);
  }
  async create(p: NewProject) {
    const row: ProjectRow = { ...p, id: this.id(), description: p.description ?? null, status: 'active', createdAt: new Date(), updatedAt: new Date() };
    this.projects.push(row);
    return row;
  }
  async update(id: string, patch: ProjectPatch) {
    const p = this.projects.find((x) => x.id === id)!;
    Object.assign(p, patch);
    return p;
  }
  async softDelete(id: string) {
    this.projects.find((x) => x.id === id)!.deleted = true;
  }
  async listScopes(projectId: string) {
    return this.scopes.filter((s) => s.projectId === projectId);
  }
  async addScope(projectId: string, hostPattern: string, allowPrivate: boolean) {
    const s = { id: this.id(), projectId, hostPattern, allowPrivate, createdAt: new Date() };
    this.scopes.push(s);
    return s;
  }
  async listAssets(projectId: string, skip: number, take: number) {
    const all = this.assets.filter((a) => a.projectId === projectId);
    return { items: all.slice(skip, skip + take), total: all.length };
  }
  async assetExists(projectId: string, baseUrl: string) {
    return this.assets.some((a) => a.projectId === projectId && a.baseUrl === baseUrl);
  }
  async addAsset(projectId: string, baseUrl: string, host: string) {
    const a = { id: this.id(), projectId, baseUrl, host, createdAt: new Date() };
    this.assets.push(a);
    return a;
  }
}

class MemAudit extends AuditSink {
  entries: AuditEntry[] = [];
  async record(e: AuditEntry) {
    this.entries.push(e);
  }
}

const dns: Record<string, string[]> = {
  'app.example.com': ['93.184.216.34'],
  'internal.example.com': ['10.0.0.5'],
  'lab.local': ['172.20.0.10'],
};
const resolver = async (h: string) => {
  const r = dns[h];
  if (!r) throw new Error('ENOTFOUND');
  return r;
};

const admin: AccessClaims = { sub: 'u-admin', role: 'admin', org: 'org-1' };
const other: AccessClaims = { sub: 'u-x', role: 'admin', org: 'org-2' };

function setup() {
  const repo = new MemRepo();
  const audit = new MemAudit();
  return { repo, audit, svc: new ProjectsService(repo, audit, resolver) };
}

describe('ProjectsService', () => {
  it('creates and lists projects inside the user organization only', async () => {
    const { svc, audit } = setup();
    const p = await svc.create({ user: admin }, { name: 'Shop', environment: 'staging' });
    expect((await svc.list({ user: admin }, 1, 20)).total).toBe(1);
    expect((await svc.list({ user: other }, 1, 20)).total).toBe(0);
    await expect(svc.get({ user: other }, p.id)).rejects.toBeInstanceOf(NotFoundException);
    expect(audit.entries.map((e) => e.action)).toContain('project.create');
  });

  it('rejects duplicate names in the same organization', async () => {
    const { svc } = setup();
    await svc.create({ user: admin }, { name: 'Shop', environment: 'dev' });
    await expect(svc.create({ user: admin }, { name: 'Shop', environment: 'dev' })).rejects.toBeInstanceOf(ConflictException);
  });

  it('paginates', async () => {
    const { svc } = setup();
    for (let i = 0; i < 5; i++) await svc.create({ user: admin }, { name: `P${i}`, environment: 'dev' });
    const page = await svc.list({ user: admin }, 2, 2);
    expect(page.items).toHaveLength(2);
    expect(page.total).toBe(5);
  });

  it('soft delete hides the project', async () => {
    const { svc } = setup();
    const p = await svc.create({ user: admin }, { name: 'Shop', environment: 'dev' });
    await svc.remove({ user: admin }, p.id);
    await expect(svc.get({ user: admin }, p.id)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('rejects too broad wildcard scopes', async () => {
    const { svc } = setup();
    const p = await svc.create({ user: admin }, { name: 'Shop', environment: 'dev' });
    await expect(svc.addScope({ user: admin }, p.id, { hostPattern: '*.com' })).rejects.toThrow('wildcard too broad');
  });

  describe('assets', () => {
    async function project(excludedPaths: string[] = []) {
      const s = setup();
      const p = await s.svc.create({ user: admin }, { name: 'Shop', environment: 'dev', excludedPaths });
      return { ...s, p };
    }

    it('needs at least one scope', async () => {
      const { svc, p } = await project();
      await expect(svc.addAsset({ user: admin }, p.id, { baseUrl: 'https://app.example.com' })).rejects.toBeInstanceOf(
        UnprocessableEntityException,
      );
    });

    it('accepts an in-scope public target and normalizes it', async () => {
      const { svc, p } = await project();
      await svc.addScope({ user: admin }, p.id, { hostPattern: 'app.example.com' });
      const a = await svc.addAsset({ user: admin }, p.id, { baseUrl: 'HTTPS://App.Example.com/Shop' });
      expect(a.host).toBe('app.example.com');
      expect(a.baseUrl).toBe('https://app.example.com/shop');
      await expect(svc.addAsset({ user: admin }, p.id, { baseUrl: 'https://app.example.com/shop' })).rejects.toBeInstanceOf(
        ConflictException,
      );
    });

    it.each([
      ['out of scope host', 'https://evil.com'],
      ['private ip behind allowed pattern', 'https://internal.example.com'],
      ['metadata endpoint', 'http://169.254.169.254/latest/meta-data'],
      ['localhost', 'http://localhost:4000'],
      ['credentials in url', 'https://user:pass@app.example.com'],
      ['file scheme', 'file:///etc/passwd'],
    ])('rejects %s', async (_label, url) => {
      const { svc, p, audit } = await project();
      await svc.addScope({ user: admin }, p.id, { hostPattern: '*.example.com' });
      await expect(svc.addAsset({ user: admin }, p.id, { baseUrl: url })).rejects.toBeInstanceOf(UnprocessableEntityException);
      expect(audit.entries.some((e) => e.action === 'asset.rejected')).toBe(true);
    });

    it('rejects excluded paths', async () => {
      const { svc, p } = await project(['/admin']);
      await svc.addScope({ user: admin }, p.id, { hostPattern: 'app.example.com' });
      await expect(svc.addAsset({ user: admin }, p.id, { baseUrl: 'https://app.example.com/admin/x' })).rejects.toBeInstanceOf(
        UnprocessableEntityException,
      );
    });

    it('allows private lab target only with explicit allowPrivate scope', async () => {
      const { svc, p } = await project();
      await svc.addScope({ user: admin }, p.id, { hostPattern: 'lab.local' });
      await expect(svc.addAsset({ user: admin }, p.id, { baseUrl: 'http://lab.local' })).rejects.toBeInstanceOf(
        UnprocessableEntityException,
      );
      await svc.addScope({ user: admin }, p.id, { hostPattern: 'lab.local', allowPrivate: true });
      const a = await svc.addAsset({ user: admin }, p.id, { baseUrl: 'http://lab.local' });
      expect(a.host).toBe('lab.local');
    });

    it('refuses assets on inactive projects', async () => {
      const { svc, p } = await project();
      await svc.addScope({ user: admin }, p.id, { hostPattern: 'app.example.com' });
      await svc.update({ user: admin }, p.id, { status: 'inactive' as never });
      await expect(svc.addAsset({ user: admin }, p.id, { baseUrl: 'https://app.example.com' })).rejects.toThrow(
        'project is not active',
      );
    });
  });
});
