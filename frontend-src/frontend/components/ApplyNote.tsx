"use client";

import { useCallback, useState } from "react";
import { CheckCircle2, Loader2, XCircle } from "lucide-react";
import { runAction } from "@/lib/firewall";
import { useI18n } from "@/lib/i18n";

// Salvar e aplicar num passo só: roda a ação no gateway e mostra o resultado dela.
export function useApply(id: string) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; text: string } | null>(null);
  const apply = useCallback(async (before?: () => Promise<unknown>) => {
    setBusy(true); setRes(null);
    try {
      if (before) await before();
      const r = await runAction(id);
      setRes(r ? { ok: r.ok, text: r.summary } : { ok: false, text: t("The gateway did not answer in time. Check the state again in a moment.") });
      return !!r?.ok;
    } catch (e) { setRes({ ok: false, text: e instanceof Error ? t(e.message) : String(e) }); return false; } finally { setBusy(false); }
  }, [id, t]);
  const note = busy ? <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />{t("Applying to the gateway…")}</p>
    : res && <p role={res.ok ? "status" : "alert"} className={`flex items-start gap-2 text-sm font-medium ${res.ok ? "text-emerald-700 dark:text-emerald-400" : "text-rose-600 dark:text-rose-400"}`}>{res.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 flex-none" /> : <XCircle className="mt-0.5 h-4 w-4 flex-none" />}<span className="min-w-0 break-words">{res.text}</span></p>;
  return { busy, note, apply };
}
export async function putJson(url: string, body: unknown) {
  const r = await fetch(url, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await r.json().catch(() => null))?.error ?? `HTTP ${r.status}`);
  return r.json();
}
