const METRICS = [
  "Proyectos",
  "Activos",
  "Escaneos",
  "Vulnerabilidades abiertas",
  "Eventos de seguridad",
  "Incidentes",
] as const;

export default function OverviewPage() {
  return (
    <section>
      <h1 className="text-2xl font-semibold text-slate-100">Overview</h1>
      <div className="mt-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {METRICS.map((m) => (
          <div key={m} className="rounded border border-slate-800 bg-slate-900/60 p-5">
            <div className="text-sm text-slate-400">{m}</div>
            <div className="mt-2 text-3xl font-semibold text-slate-100">--</div>
            <div className="mt-1 text-xs text-slate-500">Sin datos</div>
          </div>
        ))}
      </div>
    </section>
  );
}
