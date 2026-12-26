"use client";

import { useEffect, useRef, useState } from "react";
import { CheckCircle2, Loader2, Play, XCircle } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";

// Botão que pede uma ação fixa ao gk-ngfw-fix (root) e acompanha o resultado em /fix/status.
type Task = { at: string; ok: boolean; summary: string } | null;
const lastOf = async (id: string): Promise<Task> => {
  const r = await fetch("/fix/status", { cache: "no-store" });
  if (!r.ok) return null;
  const s = (await r.json()) as { actions?: { id: string; last: Task }[] };
  return s.actions?.find((a) => a.id === id)?.last ?? null;
};

export default function TaskButton({ id, label, busyLabel, help }: { id: string; label: string; busyLabel: string; help: string }) {
  const { t, locale } = useI18n();
  const [last, setLast] = useState<Task>(null);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; text: string } | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => { lastOf(id).then(setLast).catch(() => {}); return () => { if (timer.current) clearTimeout(timer.current); }; }, [id]);

  const run = async () => {
    setBusy(true); setRes(null);
    const before = last?.at ?? "";
    const r = await fetch("/fix/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) }).catch(() => null);
    if (!r?.ok) { setBusy(false); setRes({ ok: false, text: t("Could not send the request. Check that gk-ngfw-fix is installed on the gateway.") }); return; }
    const started = Date.now();
    const poll = async () => {
      const l = await lastOf(id).catch(() => null);
      if (l && l.at !== before) { setLast(l); setBusy(false); setRes({ ok: l.ok, text: l.summary || (l.ok ? t("Done.") : t("It failed. Details are in /var/lib/gk-ngfw-fix/log on the gateway.")) }); return; }
      if (Date.now() - started > 180_000) { setBusy(false); setRes({ ok: false, text: t("The fix is taking longer than expected. Check again in a few minutes.") }); return; }
      timer.current = setTimeout(poll, 2000);
    };
    timer.current = setTimeout(poll, 1500);
  };

  return (
    <Card><CardContent className="flex flex-col gap-3 p-5 sm:flex-row sm:items-center">
      <div className="min-w-0 flex-1 text-sm">
        <p className="text-muted-foreground">{t(help)}</p>
        {last && !res && <p className="mt-1 text-xs text-muted-foreground">{t("Last run: {when}", { when: new Date(last.at).toLocaleString(locale) })} · {last.ok ? t("ok") : t("failed")}</p>}
        {res && <p role={res.ok ? "status" : "alert"} className={`mt-2 flex items-start gap-2 font-medium ${res.ok ? "text-emerald-700 dark:text-emerald-400" : "text-rose-600 dark:text-rose-400"}`}>{res.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 flex-none" /> : <XCircle className="mt-0.5 h-4 w-4 flex-none" />}{res.text}</p>}
      </div>
      <Button className="h-11 flex-none" onClick={run} disabled={busy}>{busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin motion-reduce:animate-none" /> : <Play className="mr-2 h-4 w-4" />}{busy ? t(busyLabel) : t(label)}</Button>
    </CardContent></Card>
  );
}
