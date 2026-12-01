"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { auth } from "@/lib/api";

/** Redirige a /login si no hay token. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [ok, setOk] = useState(false);
  useEffect(() => {
    if (!auth.get()) router.replace("/login");
    else setOk(true);
  }, [router]);
  return ok ? <>{children}</> : null;
}

export function Card({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/60 p-5">
      {title && <h2 className="mb-4 text-sm font-semibold uppercase tracking-wide text-slate-400">{title}</h2>}
      {children}
    </div>
  );
}

export const inputCls =
  "w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none";
export const btnCls =
  "rounded bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-50";

export function ErrorText({ error }: { error: string | null }) {
  return error ? <p className="mt-2 text-sm text-rose-400">{error}</p> : null;
}

const SEV: Record<string, string> = {
  critical: "bg-rose-500/15 text-rose-300 ring-rose-500/40",
  high: "bg-orange-500/15 text-orange-300 ring-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 ring-sky-500/40",
  info: "bg-slate-500/15 text-slate-300 ring-slate-500/40",
};
export function SeverityBadge({ s }: { s: string }) {
  return <span className={`rounded px-2 py-0.5 text-xs font-medium uppercase ring-1 ${SEV[s] ?? SEV.info}`}>{s}</span>;
}

const ST: Record<string, string> = {
  queued: "text-slate-300",
  running: "text-cyan-300",
  completed: "text-emerald-300",
  failed: "text-rose-300",
};
export function StatusText({ s }: { s: string }) {
  return <span className={`text-xs font-medium uppercase ${ST[s] ?? ""}`}>{s}</span>;
}
