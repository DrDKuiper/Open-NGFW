"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import { CheckCircle2, Loader2, Wrench, XCircle } from "lucide-react";
import { useI18n } from "@/lib/i18n";

// Aviso de problemas que o gateway sabe corrigir sozinho, com o botão "Corrigir".
// O painel só PEDE a correção (/fix/run); quem executa é o gk-ngfw-fix (root) no servidor, com uma lista fixa de ações.

type Check = { id: string; ok: boolean; detail: string; fixable: boolean; last_fix: { at: string; ok: boolean } | null };
type Status = { available: boolean; updated_at: string | null; checks: Check[] };

// Texto de cada problema conhecido (o detalhe técnico vem do ajudante).
const INFO: Record<string, { title: string; effect: string }> = {
  conntrack: {
    title: "The connection table is not available to the panel",
    effect: "Active connections, the states page and GeoIP enrichment stay empty until this is fixed.",
  },
};

export default function FixBanner() {
  const { t } = useI18n();
  const pathname = usePathname();
  const [st, setSt] = useState<Status | null>(null);
  const [running, setRunning] = useState<string | null>(null);
  const [result, setResult] = useState<Record<string, "ok" | "fail" | "timeout" | "error">>({});
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async (): Promise<Status | null> => {
    try {
      const r = await fetch("/fix/status", { cache: "no-store" });
      if (!r.ok) return null;
      const s = (await r.json()) as Status;
      setSt(s);
      return s;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    load();
    const id = setInterval(load, 60_000);
    return () => {
      clearInterval(id);
      if (timer.current) clearTimeout(timer.current);
    };
  }, [load, pathname]);

  const fix = async (id: string) => {
    setRunning(id);
    setResult((r) => { const n = { ...r }; delete n[id]; return n; });
    const before = st?.checks.find((c) => c.id === id)?.last_fix?.at ?? "";
    try {
      const r = await fetch("/fix/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) });
      if (!r.ok) throw new Error(String(r.status));
    } catch {
      setRunning(null);
      setResult((r) => ({ ...r, [id]: "error" }));
      return;
    }
    // espera o ajudante registrar uma tentativa nova (instalar pacote pode levar um minuto)
    const started = Date.now();
    const poll = async () => {
      const s = await load();
      const c = s?.checks.find((x) => x.id === id);
      if (c?.last_fix && c.last_fix.at !== before) {
        setRunning(null);
        setResult((r) => ({ ...r, [id]: c.ok ? "ok" : "fail" }));
        return;
      }
      if (Date.now() - started > 180_000) {
        setRunning(null);
        setResult((r) => ({ ...r, [id]: "timeout" }));
        return;
      }
      timer.current = setTimeout(poll, 2000);
    };
    timer.current = setTimeout(poll, 1500);
  };

  if (!st?.available) return null;
  const shown = st.checks.filter((c) => (!c.ok && c.fixable && INFO[c.id]) || result[c.id] === "ok");
  if (shown.length === 0) return null;

  return (
    <div className="mb-6 space-y-3">
      {shown.map((c) => {
        const res = result[c.id];
        if (res === "ok") {
          return (
            <div key={c.id} role="status" className="flex items-center gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-800 dark:text-emerald-300">
              <CheckCircle2 className="h-5 w-5 flex-none" />
              <p className="flex-1"><strong className="font-semibold">{t("Fixed.")}</strong> {c.detail}</p>
              <button type="button" onClick={() => setResult((r) => { const n = { ...r }; delete n[c.id]; return n; })} className="rounded-md px-3 py-2 text-sm font-medium hover:bg-emerald-500/10">{t("Close")}</button>
            </div>
          );
        }
        const info = INFO[c.id];
        return (
          <div key={c.id} role="alert" className="flex flex-col gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200 sm:flex-row sm:items-center">
            <Wrench className="hidden h-5 w-5 flex-none sm:block" />
            <div className="min-w-0 flex-1">
              <p className="font-semibold">{t(info.title)}</p>
              <p className="mt-0.5">{t(info.effect)}</p>
              <p className="mt-1 text-xs opacity-80">{c.detail}</p>
              {(res === "fail" || res === "timeout" || res === "error") && (
                <p className="mt-2 flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
                  <XCircle className="h-4 w-4" />
                  {res === "fail" && t("The fix did not work. Details are in /var/lib/gk-ngfw-fix/log on the gateway.")}
                  {res === "timeout" && t("The fix is taking longer than expected. Check again in a few minutes.")}
                  {res === "error" && t("Could not send the request. Check that gk-ngfw-fix is installed on the gateway.")}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={() => fix(c.id)}
              disabled={running !== null}
              className="inline-flex h-11 flex-none items-center justify-center gap-2 rounded-md bg-amber-600 px-5 text-sm font-semibold text-white transition-colors hover:bg-amber-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-600 disabled:opacity-60"
            >
              {running === c.id ? <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> : <Wrench className="h-4 w-4" />}
              {running === c.id ? t("Fixing…") : t("Fix")}
            </button>
          </div>
        );
      })}
    </div>
  );
}
