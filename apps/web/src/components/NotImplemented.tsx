import { sectionBySlug } from "@/lib/sections";

export function NotImplemented({ slug }: { slug: string }) {
  const { label } = sectionBySlug(slug);
  return (
    <section>
      <h1 className="text-2xl font-semibold text-slate-100">{label}</h1>
      <div
        role="status"
        className="mt-6 rounded border border-dashed border-slate-700 bg-slate-900/40 p-8 text-center"
      >
        <p className="text-lg text-slate-200">No implementado todavía</p>
        <p className="mt-1 text-sm text-slate-500">Esta sección aún no tiene funcionalidad.</p>
      </div>
    </section>
  );
}
