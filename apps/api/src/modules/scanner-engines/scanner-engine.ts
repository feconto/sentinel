import type { ScopePolicy } from '../scope';

export type SeverityLevel = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface NormalizedFinding {
  ruleId: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  cwe?: string;
  owasp?: string;
  /** origin + path, sin query. */
  endpoint: string;
  parameter?: string;
  /** Nunca secretos: valores de cookies y tokens se omiten. */
  evidence: Record<string, unknown>;
  remediation?: string;
}

export interface ScanContext {
  scanId: string;
  targetUrl: string;
  /** Una politica por scope autorizado; el objetivo debe pasar al menos una. */
  policies: ScopePolicy[];
  timeoutMs: number;
}

export interface EngineResult {
  engine: string;
  version: string;
  findings: NormalizedFinding[];
  /** Datos de cobertura: urls visitadas, estado HTTP final, etc. */
  coverage: Record<string, unknown>;
}

/** Contrato comun de motores (ZAP y Nuclei se agregan en Fase 3). */
export interface ScannerEngine {
  readonly id: string;
  readonly version: string;
  run(ctx: ScanContext, signal: AbortSignal): Promise<EngineResult>;
}
