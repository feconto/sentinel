"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { Card, ErrorText, RequireAuth, SeverityBadge, StatusText } from "@/components/ui";
import { api, type Finding, type Scan } from "@/lib/api";

export default function ScanDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let stop = false;
    async function tick() {
      try {
        const s = await api.scan(id);
        if (stop) return;
        setScan(s);
        if (s.status === "completed") setFindings((await api.findings(id)).items);
        if (s.status === "queued" || s.status === "running") setTimeout(tick, 2000);
      } catch (e) {
        setError((e as Error).message);
      }
    }
    void tick();
    return () => {
      stop = true;
    };
  }, [id]);

  return (
    <RequireAuth>
      <section className="space-y-6">
        <Link href="/scan-center" className="text-sm text-cyan-400 underline">&larr; Scan Center</Link>
        <ErrorText error={error} />
        {scan && (
          <Card title="Escaneo">
            <dl className="grid grid-cols-2 gap-2 text-sm md:grid-cols-4">
              <div><dt className="text-xs text-slate-500">Objetivo</dt><dd className="font-mono text-slate-200">{scan.asset.baseUrl}</dd></div>
              <div><dt className="text-xs text-slate-500">Estado</dt><dd><StatusText s={scan.status} /></dd></div>
              <div><dt className="text-xs text-slate-500">Perfil</dt><dd className="text-slate-200">{scan.profile}</dd></div>
              <div><dt className="text-xs text-slate-500">Cobertura</dt><dd className="text-slate-200">{scan.summary?.coverage ? `${scan.summary.coverage.pagesCrawled ?? 0} paginas, ${scan.summary.coverage.requests ?? 0} peticiones, ${scan.summary.coverage.paramsTested ?? 0} parametros` : "--"}</dd></div>
            </dl>
            {scan.error && <p className="mt-3 text-sm text-rose-400">{scan.error}</p>}
            {scan.summary && (
              <div className="mt-4 flex flex-wrap gap-3 text-sm">
                {(["critical", "high", "medium", "low", "info"] as const).map((s) => (
                  <span key={s} className="flex items-center gap-1"><SeverityBadge s={s} /> {scan.summary?.bySeverity[s] ?? 0}</span>
                ))}
              </div>
            )}
          </Card>
        )}
        {scan?.status === "completed" && (
          <Card title={`Hallazgos (${findings.length})`}>
            <p className="mb-3 text-xs text-slate-500">
              Estado &quot;detected&quot;: observacion directa del escaner, aun sin verificar por una persona.
            </p>
            <div className="space-y-3">
              {findings.map((f) => (
                <details key={f.id} className="rounded border border-slate-800 bg-slate-950/50 p-3">
                  <summary className="cursor-pointer text-sm text-slate-100">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge s={f.severity} /> {f.title}
                      <span className="text-xs text-slate-500">{f.cwe}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-semibold uppercase text-slate-500">URL:</span>
                      <a
                        href={f.endpoint}
                        target="_blank"
                        rel="noopener noreferrer"
                        onClick={(e) => e.stopPropagation()}
                        className="break-all font-mono text-cyan-300 underline hover:text-cyan-200"
                      >
                        {f.endpoint}
                      </a>
                      {f.parameter && (
                        <span className="rounded bg-amber-500/15 px-2 py-0.5 text-amber-300">parametro: {f.parameter}</span>
                      )}
                    </div>
                  </summary>
                  <div className="mt-2 space-y-2 text-sm text-slate-300">
                    <p>{f.description}</p>
                    {f.remediation && <p><span className="text-slate-500">Correccion: </span>{f.remediation}</p>}
                    <p className="text-xs text-slate-500">{f.owasp}</p>
                    <pre className="overflow-x-auto rounded bg-slate-900 p-2 text-xs text-slate-400">{JSON.stringify(f.evidence, null, 2)}</pre>
                  </div>
                </details>
              ))}
            </div>
          </Card>
        )}
      </section>
    </RequireAuth>
  );
}
