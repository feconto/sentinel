"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Card, ErrorText, RequireAuth, SeverityBadge, inputCls } from "@/components/ui";
import { api, type FindingWithContext } from "@/lib/api";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const STATUSES = [
  "detected",
  "needs_verification",
  "confirmed",
  "false_positive",
  "accepted_risk",
  "fixed",
  "reopened",
] as const;

export default function VulnerabilitiesPage() {
  const [items, setItems] = useState<FindingWithContext[]>([]);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .allFindings({ severity: severity || undefined, status: status || undefined })
      .then((p) => setItems(p.items))
      .catch((e: Error) => setError(e.message));
  }, [severity, status]);
  useEffect(() => {
    load();
  }, [load]);

  async function changeStatus(id: string, next: string) {
    setBusyId(id);
    setError(null);
    try {
      await api.setFindingStatus(id, next);
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <RequireAuth>
      <section className="space-y-6">
        <h1 className="text-2xl font-semibold text-slate-100">Vulnerabilities</h1>
        <Card>
          <div className="flex flex-wrap gap-3">
            <select className={`${inputCls} max-w-[10rem]`} value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">Toda severidad</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
            <select className={`${inputCls} max-w-[14rem]`} value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">Todo estado</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
          <ErrorText error={error} />
        </Card>

        <Card title={`Hallazgos (${items.length})`}>
          {items.length === 0 ? (
            <p className="text-sm text-slate-500">Sin hallazgos con este filtro.</p>
          ) : (
            <div className="space-y-2">
              {items.map((f) => (
                <div key={f.id} className="rounded border border-slate-800 bg-slate-950/50 p-3">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <SeverityBadge s={f.severity} />
                    <span className="text-slate-100">{f.title}</span>
                    <Link className="text-xs text-cyan-400 underline" href={`/scans/${f.scan.id}`}>
                      {f.scan.project.name}
                    </Link>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-2 rounded bg-slate-900 px-2 py-1.5">
                    <span className="text-xs font-semibold uppercase text-slate-500">URL:</span>
                    <a
                      href={f.endpoint}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="break-all font-mono text-sm text-cyan-300 underline hover:text-cyan-200"
                      title="Abrir la URL exacta del hallazgo en una pestana nueva"
                    >
                      {f.endpoint}
                    </a>
                    {f.parameter && (
                      <span className="rounded bg-amber-500/15 px-2 py-0.5 text-xs text-amber-300">
                        parametro: {f.parameter}
                      </span>
                    )}
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <span className="text-xs text-slate-500">{f.cwe} {f.owasp}</span>
                    <select
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
                      value={f.status}
                      disabled={busyId === f.id}
                      onChange={(e) => changeStatus(f.id, e.target.value)}
                    >
                      {STATUSES.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </select>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
        <p className="text-xs text-slate-500">
          &quot;detected&quot; es solo una observacion automatica. Pasarlo a &quot;confirmed&quot; es una decision
          de una persona con evidencia, nunca algo que la IA decide sola.
        </p>
      </section>
    </RequireAuth>
  );
}
