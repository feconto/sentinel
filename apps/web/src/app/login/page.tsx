"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Card, ErrorText, btnCls, inputCls } from "@/components/ui";
import { api, auth } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.login(email, password);
      auth.set(r.accessToken);
      router.replace("/scan-center");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="mx-auto mt-16 max-w-sm">
      <Card title="Iniciar sesion">
        <form onSubmit={submit} className="space-y-3">
          <input className={inputCls} type="email" placeholder="email" autoComplete="username"
            value={email} onChange={(e) => setEmail(e.target.value)} required />
          <input className={inputCls} type="password" placeholder="contrasena" autoComplete="current-password"
            value={password} onChange={(e) => setPassword(e.target.value)} required />
          <button className={`${btnCls} w-full`} disabled={busy}>{busy ? "Entrando..." : "Entrar"}</button>
          <ErrorText error={error} />
        </form>
      </Card>
    </section>
  );
}
