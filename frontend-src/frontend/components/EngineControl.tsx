"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { CheckCircle2, Loader2, Play, RefreshCw, Square, XCircle } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

// Liga, reaplica e para os motores do gateway. O painel gera os arquivos (/api/engines/generate) e PEDE a ação ao
// gk-ngfw-fix (root), que instala com validação e reversão, aplica as assinaturas desativadas e reinicia o Suricata.

type Task = { at: string; ok: boolean; summary: string } | null;
type Status = { available: boolean; engine: { suricata: string; suricata_enabled: string; unbound: string } | null; actions: { id: string; last: Task }[] };
type Act = "engines-start" | "suricata-stop";

export default function EngineControl() {
  const { t, locale } = useI18n();
  const [st, setSt] = useState<Status | null>(null);
  const [busy, setBusy] = useState<Act | null>(null);
  const [step, setStep] = useState("");
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirmStop, setConfirmStop] = useState(false);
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
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [load]);

  const lastOf = (s: Status | null, id: Act) => s?.actions.find((a) => a.id === id)?.last ?? null;

  const run = async (id: Act) => {
    setBusy(id); setResult(null); setConfirmStop(false);
    const before = lastOf(st, id)?.at ?? "";
    try {
      if (id === "engines-start") {
        setStep(t("Generating the configuration files…"));
        await http("/engines/generate", { method: "POST" });
      }
      setStep(id === "engines-start" ? t("Installing and starting the engine on the gateway (may take a minute)…") : t("Stopping the engine…"));
      const r = await fetch("/fix/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) });
      if (!r.ok) throw new Error(t("Could not send the request. Check that gk-ngfw-fix is installed on the gateway."));
    } catch (e) {
      setBusy(null); setStep("");
      setResult({ ok: false, text: e instanceof Error ? e.message : String(e) });
      return;
    }
    const started = Date.now();
    const poll = async () => {
      const s = await load();
      const last = lastOf(s, id);
      if (last && last.at !== before) {
        setBusy(null); setStep("");
        setResult({ ok: last.ok, text: last.summary || (last.ok ? t("Done.") : t("It failed. Details are in /var/lib/gk-ngfw-fix/log on the gateway.")) });
        return;
      }
      if (Date.now() - started > 300_000) {
        setBusy(null); setStep("");
        setResult({ ok: false, text: t("The fix is taking longer than expected. Check again in a few minutes.") });
        return;
      }
      timer.current = setTimeout(poll, 2500);
    };
    timer.current = setTimeout(poll, 2000);
  };

  if (st && !st.available) {
    return <p role="note" className="rounded-lg border border-border bg-muted px-4 py-3 text-sm text-muted-foreground">{t("Engine control needs gk-ngfw-fix installed on the gateway (fix/instalar-fix.sh).")}</p>;
  }

  const sur = st?.engine?.suricata ?? "";
  const active = sur === "active";
  const failed = sur === "failed";
  const onBoot = st?.engine?.suricata_enabled === "enabled";
  const last = lastOf(st, "engines-start");
  const dot = active ? "bg-emerald-500" : failed ? "bg-rose-500" : "bg-slate-400";

  return (
    <Card>
      <CardContent className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center">
        <div className="min-w-0 flex-1">
          <p className="flex items-center gap-2 text-base font-semibold">
            <span className={`h-2.5 w-2.5 flex-none rounded-full ${dot}`} aria-hidden="true" />
            {!st ? t("Checking engine…") : active ? t("Suricata engine running") : failed ? t("Suricata engine failed") : t("Suricata engine stopped")}
          </p>
          <p className="mt-1 text-sm text-muted-foreground">
            {active
              ? onBoot ? t("Starts automatically with the gateway.") : t("Running, but will not start after a reboot.")
              : t("Saved settings are not being enforced. Start the engine to apply them.")}
            {last && ` ${t("Last apply: {when}", { when: new Date(last.at).toLocaleString(locale) })}.`}
          </p>
          <p className="mt-1 text-xs text-muted-foreground">{t("Applying installs the IPS and the web filter settings together.")}</p>
          {busy && <p role="status" className="mt-2 flex items-center gap-2 text-sm text-foreground"><Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />{step}</p>}
          {result && (
            <p role={result.ok ? "status" : "alert"} className={`mt-2 flex items-start gap-2 text-sm font-medium ${result.ok ? "text-emerald-700 dark:text-emerald-400" : "text-rose-600 dark:text-rose-400"}`}>
              {result.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 flex-none" /> : <XCircle className="mt-0.5 h-4 w-4 flex-none" />}{result.text}
            </p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          {confirmStop ? (
            <>
              <span className="self-center text-sm">{t("Stop? Traffic will no longer be inspected.")}</span>
              <Button variant="destructive" disabled={!!busy} onClick={() => run("suricata-stop")}>{t("Stop engine")}</Button>
              <Button variant="outline" onClick={() => setConfirmStop(false)}>{t("Cancel")}</Button>
            </>
          ) : (
            <>
              <Button className="h-11" disabled={!!busy || !st} onClick={() => run("engines-start")}>
                {busy === "engines-start" ? <Loader2 className="mr-2 h-4 w-4 animate-spin motion-reduce:animate-none" /> : active ? <RefreshCw className="mr-2 h-4 w-4" /> : <Play className="mr-2 h-4 w-4" />}
                {active ? t("Apply configuration") : t("Start engine")}
              </Button>
              {(active || failed) && (
                <Button className="h-11" variant="outline" disabled={!!busy} onClick={() => setConfirmStop(true)}>
                  <Square className="mr-2 h-4 w-4" />{t("Stop engine")}
                </Button>
              )}
            </>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
