/**
 * Cliente de la API. Solo configuracion publica: nunca secretos ni claves de IA.
 * El token de acceso dura 15 min y se guarda en sessionStorage (se borra al cerrar la pestana).
 */
export const API_URL: string = (process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:4000").replace(/\/+$/, "");

const TOKEN_KEY = "sentinel.access";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly code?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export const auth = {
  get: (): string | null => (typeof window === "undefined" ? null : sessionStorage.getItem(TOKEN_KEY)),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

// shortcut: response bodies are cast, not validated; add runtime validation (zod) with the OpenAPI contract.
export async function apiFetch<T>(path: string, init?: RequestInit & { json?: unknown }): Promise<T> {
  const token = auth.get();
  const res = await fetch(`${API_URL}/api/v1${path}`, {
    ...init,
    body: init?.json !== undefined ? JSON.stringify(init.json) : init?.body,
    headers: {
      Accept: "application/json",
      ...(init?.json !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...init?.headers,
    },
  });
  if (!res.ok) {
    let msg = `Error ${res.status}`;
    let code: string | undefined;
    try {
      const b = (await res.json()) as { message?: unknown; code?: string; reason?: string };
      code = b.code;
      if (b.reason) msg = `${b.code ?? "error"}: ${b.reason}`;
      else if (Array.isArray(b.message)) msg = b.message.join(", ");
      else if (typeof b.message === "string") msg = b.message;
    } catch {
      /* cuerpo no JSON */
    }
    throw new ApiError(res.status, msg, code);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

export interface Page<T> {
  items: T[];
  page: number;
  pageSize: number;
  total: number;
}
export interface Project {
  id: string;
  name: string;
  description: string | null;
  environment: string;
  status: "active" | "inactive";
  createdAt: string;
}
export interface Scope {
  id: string;
  hostPattern: string;
  allowPrivate: boolean;
}
export type ScanStatus = "queued" | "running" | "completed" | "failed";
export interface Scan {
  id: string;
  projectId: string;
  profile: string;
  status: ScanStatus;
  error: string | null;
  summary: {
    total: number;
    bySeverity: Record<string, number>;
    coverage?: {
      status?: number;
      requests?: number;
      pagesCrawled?: number;
      paramsTested?: number;
      modules?: string[];
      limits?: string;
      moduleErrors?: Record<string, string>;
      auth?: { attempted: boolean; ok: boolean; username?: string; reason?: string };
    };
  } | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  asset: { baseUrl: string };
  project?: { id: string; name: string };
}
export type Intensity = "low" | "medium" | "high" | "aggressive";
export interface IntensityInfo {
  id: Intensity;
  label: string;
  description: string;
  modules: string[];
  maxPages: number;
  maxRequests: number;
}
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  cwe: string | null;
  owasp: string | null;
  endpoint: string;
  parameter: string | null;
  evidence: Record<string, unknown>;
  remediation: string | null;
  status: string;
}

export interface FindingWithContext extends Finding {
  asset: { baseUrl: string };
  scan: { id: string; projectId: string; project: { name: string } };
}

export const api = {
  projects: () => apiFetch<Page<Project>>("/projects?pageSize=100"),
  createProject: (name: string, environment: string) =>
    apiFetch<Project>("/projects", { method: "POST", json: { name, environment } }),
  scopes: (id: string) => apiFetch<Scope[]>(`/projects/${id}/scopes`),
  addScope: (id: string, hostPattern: string, allowPrivate: boolean) =>
    apiFetch<Scope>(`/projects/${id}/scopes`, { method: "POST", json: { hostPattern, allowPrivate } }),
  scans: (projectId: string) => apiFetch<Page<Scan>>(`/projects/${projectId}/scans?pageSize=20`),
  startScan: (projectId: string, url: string, profile: Intensity, loginUrl?: string, credentials?: string) =>
    apiFetch<Scan>(`/projects/${projectId}/scans`, { method: "POST", json: { url, profile, loginUrl, credentials } }),
  intensities: () => apiFetch<IntensityInfo[]>("/scan-intensities"),
  scan: (id: string) => apiFetch<Scan>(`/scans/${id}`),
  findings: (id: string) => apiFetch<Page<Finding>>(`/scans/${id}/findings?pageSize=100`),
  allFindings: (filter: { severity?: string; status?: string; projectId?: string } = {}) => {
    const q = new URLSearchParams({ pageSize: "100" });
    if (filter.severity) q.set("severity", filter.severity);
    if (filter.status) q.set("status", filter.status);
    if (filter.projectId) q.set("projectId", filter.projectId);
    return apiFetch<Page<FindingWithContext>>(`/findings?${q.toString()}`);
  },
  setFindingStatus: (id: string, status: string) =>
    apiFetch<Finding>(`/findings/${id}`, { method: "PATCH", json: { status } }),
};
