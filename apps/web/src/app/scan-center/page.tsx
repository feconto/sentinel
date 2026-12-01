"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Card, ErrorText, RequireAuth, StatusText, btnCls, inputCls } from "@/components/ui";
import { api, type Project, type Scan } from "@/lib/api";

export default function ScanCenterPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState("");
  const [url, setUrl] = useState("");
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.projects()
      .then((p) => {
        setProjects(p.items);
        if (p.items[0]) setProjectId(p.items[0].id);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  const loadScans = useCallback(() => {
    if (projectId) api.scans(projectId).then((p) => setScans(p.items)).catch((e: Error) => setError(e.message));
  }, [projectId]);
  useEffect(() => {
    loadScans();
  }, [loadScans]);

  // Refresca mientras haya escaneos en curso.
  const pending = scans.some((s) => s.status === "queued" || s.status === "running");
  useEffect(() => {
    if (!pending) return;
    const t = setInterval(loadScans, 2000);
    return () => clearInterval(t);
  }, [pending, loadScans]);

  async function start(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.startScan(projectId, url.trim());
      loadScans();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <RequireAuth>
      <section className="space-y-6">
        <h1 className="text-2xl font-semibold text-slate-100">Scan Center</h1>
        <Card title="Nuevo escaneo pasivo">
          {projects.length === 0 ? (
            <p className="text-sm text-slate-400">
              Primero crea un proyecto y su alcance en <Link className="text-cyan-400 underline" href="/projects">Projects</Link>.
            </p>
          ) : (
            <form onSubmit={start} className="space-y-3">
              <select className={inputCls} value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
              <input className={`${inputCls} font-mono`} type="url" placeholder="https://app.midominio.com/"
                value={url} onChange={(e) => setUrl(e.target.value)} required />
              <p className="text-xs text-slate-500">
                Solo objetivos propios o autorizados. La URL debe estar dentro del alcance del proyecto. Perfil pasivo: un GET y
                analisis de cabeceras y cookies, sin payloads.
              </p>
              <button className={btnCls} disabled={busy || !projectId}>{busy ? "Iniciando..." : "Iniciar prueba"}</button>
              <ErrorText error={error} />
            </form>
          )}
        </Card>

        <Card title="Escaneos del proyecto">
          {scans.length === 0 ? (
            <p className="text-sm text-slate-500">Sin escaneos todavia.</p>
          ) : (
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-slate-500">
                <tr><th className="py-2">URL</th><th>Estado</th><th>Hallazgos</th><th>Creado</th><th /></tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-t border-slate-800">
                    <td className="py-2 font-mono text-slate-200">{s.asset.baseUrl}</td>
                    <td><StatusText s={s.status} />{s.error && <div className="text-xs text-rose-400">{s.error}</div>}</td>
                    <td className="text-slate-300">{s.summary ? s.summary.total : "--"}</td>
                    <td className="text-xs text-slate-500">{new Date(s.createdAt).toLocaleString()}</td>
                    <td><Link className="text-cyan-400 underline" href={`/scans/${s.id}`}>ver</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </section>
    </RequireAuth>
  );
}
