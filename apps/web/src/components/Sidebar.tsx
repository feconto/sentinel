"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { SECTIONS } from "@/lib/sections";

export function Sidebar() {
  const pathname = usePathname();
  return (
    <aside className="flex w-full shrink-0 flex-col border-b border-slate-800 bg-[#0d131a] md:min-h-screen md:w-64 md:border-b-0 md:border-r">
      <div className="px-5 py-4 text-lg font-bold tracking-widest text-emerald-400">
        SENTINEL AI
      </div>
      <nav aria-label="Secciones" className="flex gap-1 overflow-x-auto px-2 pb-2 md:flex-col md:overflow-visible">
        {SECTIONS.map((s) => {
          const active = s.href === "/" ? pathname === "/" : pathname.startsWith(s.href);
          return (
            <Link
              key={s.slug}
              href={s.href}
              aria-current={active ? "page" : undefined}
              className={`whitespace-nowrap rounded px-3 py-2 text-sm ${
                active
                  ? "bg-emerald-500/10 text-emerald-300"
                  : "text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              }`}
            >
              {s.label}
            </Link>
          );
        })}
      </nav>
    </aside>
  );
}
