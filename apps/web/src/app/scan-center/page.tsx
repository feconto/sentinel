"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Card, ErrorText, RequireAuth, StatusText, btnCls, inputCls } from "@/components/ui";
import { api, type Intensity, type IntensityInfo, type Project, type Scan } from "@/lib/api";

export default function ScanCenterPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState("");
  const [url, setUrl] = useState("");
  const [loginUrl, setLoginUrl] = useState("");
  const [credentials, setCredentials] = useState("");
  const [levels, setLevels] = useState<IntensityInfo[]>([]);
  const [level, setLevel] = useState<Intensity>("medium");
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
    api.intensities().then(setLevels).catch(() => undefined);
  }, []);

  const loadScans = useCallback(() => {
    if (projectId) api.scans(projectId).then((p) => setScans(p.items)).catch((e: Error) => setError(e.message));
  }, [projectId]);
  useEffect(() => {
    loadScans();
  }, [loadScans]);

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
      await api.startScan(projectId, url.trim(), level, loginUrl.trim() || undefined, credentials.trim() || undefined);
      loadScans();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const current = levels.find((l) => l.id === level);

  return (
    <RequireAuth>
      <section className="space-y-6">
        <h1 className="text-2xl font-semibold text-slate-100">Scan Center</h1>
        <Card title="Nuevo escaneo">
          {projects.length === 0 ? (
            <p className="text-sm text-slate-400">
              Primero crea un proyecto y su alcance en <Link className="text-cyan-400 underline" href="/projects">Projects</Link>.
            </p>
          ) : (
            <form onSubmit={start} className="space-y-4">
              <select className={inputCls} value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
              <input className={`${inputCls} font-mono`} type="url" placeholder="https://app.midominio.com/"
                value={url} onChange={(e) => setUrl(e.target.value)} required />

              <div>
                <div className="mb-2 text-xs text-slate-400">Intensidad</div>
                <div className="grid gap-2 sm:grid-cols-4">
                  {levels.map((l) => (
                    <button type="button" key={l.id} onClick={() => setLevel(l.id)}
                      className={`rounded border px-3 py-2 text-left text-sm ${level === l.id ? "border-cyan-500 bg-cyan-500/10 text-cyan-200" : "border-slate-700 text-slate-300 hover:border-slate-500"}`}>
                      <div className="font-medium">{l.label}</div>
                      <div className="text-xs text-slate-500">hasta {l.maxPages} paginas</div>
                    </button>
                  ))}
                </div>
                {current && (
                  <div className="mt-2 text-xs text-slate-400">
                    <p>{current.description}</p>
                    <p className="mt-1 text-slate-500">Modulos: {current.modules.join(", ")}. Maximo {current.maxRequests} peticiones.</p>
                  </div>
                )}
              </div>

              <div>
                <div className="mb-2 text-xs text-slate-400">
                  Aplicacion con login (opcional): usuarios y contrasenas a probar
                </div>
                <input className={`${inputCls} mb-2 font-mono`} type="url"
                  placeholder="URL de login, si es distinta de la URL anterior (opcional)"
                  value={loginUrl} onChange={(e) => setLoginUrl(e.target.value)} />
                <textarea className={`${inputCls} font-mono`} rows={4}
                  placeholder={"admin:password1\njuan:pass123"}
                  value={credentials} onChange={(e) => setCredentials(e.target.value)} />
                <p className="mt-1 text-xs text-slate-500">
                  Una credencial por linea, formato usuario:contrasena. Se prueban en orden y se usa la primera que
                  funcione. No se guardan: viven solo en memoria mientras corre este escaneo.
                </p>
              </div>

              <p className="text-xs text-slate-500">
                Solo objetivos propios o autorizados. La URL debe estar dentro del alcance del proyecto.
                Ningun nivel envia pruebas destructivas ni de denegacion de servicio.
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
                <tr><th className="py-2">URL</th><th>Nivel</th><th>Login</th><th>Estado</th><th>Hallazgos</th><th>Creado</th><th /></tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-t border-slate-800">
                    <td className="py-2 font-mono text-slate-200">{s.asset.baseUrl}</td>
                    <td className="text-slate-300">{s.profile}</td>
                    <td className="text-xs">
                      {s.summary?.coverage?.auth?.attempted ? (
                        s.summary.coverage.auth.ok ? (
                          <span className="text-emerald-300">entro como {s.summary.coverage.auth.username}</span>
                        ) : (
                          <span className="text-amber-300">fallo ({s.summary.coverage.auth.reason})</span>
                        )
                      ) : (
                        <span className="text-slate-500">sin login</span>
                      )}
                    </td>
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
