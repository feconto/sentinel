"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Card, ErrorText, RequireAuth, btnCls, inputCls } from "@/components/ui";
import { api, type Project, type Scope } from "@/lib/api";

function ScopeEditor({ project }: { project: Project }) {
  const [scopes, setScopes] = useState<Scope[]>([]);
  const [host, setHost] = useState("");
  const [priv, setPriv] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => api.scopes(project.id).then(setScopes).catch((e: Error) => setError(e.message)), [project.id]);
  useEffect(() => {
    void load();
  }, [load]);

  async function add(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.addScope(project.id, host.trim(), priv);
      setHost("");
      setPriv(false);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="mt-3 border-t border-slate-800 pt-3">
      <div className="text-xs text-slate-400">Alcance autorizado</div>
      <ul className="mt-1 space-y-1 text-sm">
        {scopes.length === 0 && <li className="text-slate-500">Sin alcance. No se puede escanear.</li>}
        {scopes.map((s) => (
          <li key={s.id} className="font-mono text-slate-200">
            {s.hostPattern}
            {s.allowPrivate && <span className="ml-2 text-xs text-amber-300">(red privada: laboratorio)</span>}
          </li>
        ))}
      </ul>
      <form onSubmit={add} className="mt-2 flex flex-wrap items-center gap-2">
        <input className={`${inputCls} max-w-xs`} placeholder="app.midominio.com o *.midominio.com"
          value={host} onChange={(e) => setHost(e.target.value)} required />
        <label className="flex items-center gap-1 text-xs text-slate-400">
          <input type="checkbox" checked={priv} onChange={(e) => setPriv(e.target.checked)} /> permitir red privada (lab)
        </label>
        <button className={btnCls}>Agregar</button>
      </form>
      <ErrorText error={error} />
    </div>
  );
}

export default function ProjectsPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [name, setName] = useState("");
  const [env, setEnv] = useState("staging");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => api.projects().then((p) => setProjects(p.items)).catch((e: Error) => setError(e.message)), []);
  useEffect(() => {
    void load();
  }, [load]);

  async function create(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.createProject(name.trim(), env.trim());
      setName("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <RequireAuth>
      <section className="space-y-6">
        <h1 className="text-2xl font-semibold text-slate-100">Projects</h1>
        <Card title="Nuevo proyecto">
          <form onSubmit={create} className="flex flex-wrap gap-2">
            <input className={`${inputCls} max-w-xs`} placeholder="nombre" value={name} onChange={(e) => setName(e.target.value)} required />
            <input className={`${inputCls} max-w-[10rem]`} placeholder="entorno" value={env} onChange={(e) => setEnv(e.target.value)} required />
            <button className={btnCls}>Crear</button>
          </form>
          <ErrorText error={error} />
        </Card>
        {projects.map((p) => (
          <Card key={p.id}>
            <div className="flex items-baseline justify-between">
              <div className="text-lg text-slate-100">{p.name}</div>
              <div className="text-xs text-slate-500">{p.environment} - {p.status}</div>
            </div>
            <ScopeEditor project={p} />
          </Card>
        ))}
      </section>
    </RequireAuth>
  );
}
