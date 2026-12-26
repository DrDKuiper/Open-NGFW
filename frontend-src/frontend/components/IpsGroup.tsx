"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Alerts, PageHeader } from "@/components/crud";
import { IpsAlert, IpsOverview, SEVERITY_CLASS, alertCategory, catLabel, dash, errText, fmtTime, ipsAlerts, ipsOverview, ipsSave } from "@/lib/engines";
import AlertDetail from "@/components/AlertDetail";
import { useI18n } from "@/lib/i18n";

// Uma visão do IPS restrita a um grupo de categorias ET Open: liga/desliga as categorias e mostra os alertas recentes delas.
// categories = null usa todas as categorias disponíveis no backend.
export default function IpsGroup({ title, subtitle, categories }: { title: string; subtitle: string; categories: string[] | null }) {
  const { t, locale } = useI18n();
  const [ov, setOv] = useState<IpsOverview | null>(null);
  const [disabled, setDisabled] = useState<string[]>([]);
  const [alerts, setAlerts] = useState<IpsAlert[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const [detail, setDetail] = useState<IpsAlert | null>(null);

  const load = useCallback(async () => {
    try {
      const [o, a] = await Promise.all([ipsOverview(), ipsAlerts(500)]);
      setOv(o); setDisabled(o.settings.disabled_categories); setAlerts(a); setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const cats = useMemo(() => (categories ?? ov?.categories_available ?? []).filter((c) => !ov || ov.categories_available.includes(c)), [categories, ov]);
  const mine = useMemo(() => alerts.map((a) => ({ a, cat: alertCategory(a, cats) })).filter((x) => x.cat), [alerts, cats]);
  const perCat = useMemo(() => { const m: Record<string, number> = {}; mine.forEach((x) => { m[x.cat!] = (m[x.cat!] ?? 0) + 1; }); return m; }, [mine]);
  const changed = ov ? JSON.stringify([...disabled].sort()) !== JSON.stringify([...ov.settings.disabled_categories].sort()) : false;
  const on = cats.filter((c) => !disabled.includes(c)).length;

  const toggle = (c: string) => setDisabled((d) => (d.includes(c) ? d.filter((x) => x !== c) : [...d, c]));
  const setAll = (enable: boolean) => setDisabled((d) => (enable ? d.filter((x) => !cats.includes(x)) : Array.from(new Set([...d, ...cats]))));
  const save = async () => {
    setSaving(true); setError(""); setNotice("");
    try { await ipsSave({ disabled_categories: disabled }); setNotice(t("Settings saved. Generate the files and apply them on the gateway.")); await load(); }
    catch (e) { setError(errText(e)); } finally { setSaving(false); }
  };

  const s = ov?.settings;
  return (
    <div className="space-y-6">
      <PageHeader title={t(title)} subtitle={t(subtitle)}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />

      {s && (
        <div className="grid gap-4 sm:grid-cols-3">
          <Stat label={t("Engine")} value={!s.enabled ? t("Disabled") : ov.engine.suricata_active ? (s.mode === "ips" ? t("IPS (blocks)") : t("IDS (alerts only)")) : t("Stopped")} tone={s.enabled && ov.engine.suricata_active ? "ok" : "warn"} />
          <Stat label={t("Active categories in this group")} value={`${on} / ${cats.length}`} tone={on === cats.length ? "ok" : "warn"} />
          <Stat label={t("Recent alerts in this group")} value={mine.length.toLocaleString(locale)} tone={mine.length ? "alert" : "ok"} hint={t("among the last {n} alerts", { n: alerts.length })} />
        </div>
      )}

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-2">
          <CardTitle className="text-base">{t("Rule categories")}</CardTitle>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={() => setAll(true)}>{t("Enable all")}</Button>
            <Button size="sm" variant="outline" onClick={() => setAll(false)}>{t("Disable all")}</Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-3">
            {cats.map((c) => (
              <label key={c} className="flex min-h-[32px] items-center justify-between gap-3 text-sm">
                <span className="flex items-center gap-2"><input type="checkbox" className="h-4 w-4" checked={!disabled.includes(c)} onChange={() => toggle(c)} />{catLabel(c)}</span>
                {perCat[c] ? <Badge variant="secondary" className="tabular-nums">{perCat[c]}</Badge> : null}
              </label>
            ))}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
            <p className="text-xs text-muted-foreground">{t("Disabled categories stop generating alerts and blocks. Changes take effect after generating the files and applying them on the gateway.")}</p>
            <Button onClick={save} disabled={!changed || saving}>{saving ? t("Saving…") : t("Save")}</Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">{t("Recent alerts in this group")}</CardTitle>
        </CardHeader>
        <CardContent>
          {mine.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">{s && !ov.engine.eve_log_present ? t("The Suricata log does not exist yet: the engine has not run on this gateway.") : t("No alerts in this group.")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="py-2 pr-3 font-medium">{t("Time")}</th><th className="py-2 pr-3 font-medium">{t("Signature")}</th><th className="py-2 pr-3 font-medium">{t("Severity")}</th><th className="py-2 pr-3 font-medium">{t("Source")}</th><th className="py-2 pr-3 font-medium">{t("Destination")}</th><th className="py-2 font-medium">{t("Action")}</th></tr></thead>
                <tbody>
                  {mine.slice(0, 50).map(({ a }, i) => (
                    <tr key={i} tabIndex={0} role="button" onClick={() => setDetail(a)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setDetail(a))} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none">
                      <td className="whitespace-nowrap py-2 pr-3 tabular-nums text-muted-foreground">{fmtTime(a.timestamp, locale)}</td>
                      <td className="py-2 pr-3">{a.threat_name}</td>
                      <td className="py-2 pr-3"><span className={`rounded px-1.5 py-0.5 text-xs font-medium ${SEVERITY_CLASS[a.severity] ?? ""}`}>{t(a.severity)}</span></td>
                      <td className="py-2 pr-3 font-mono text-xs">{dash(a.src_ip)}</td>
                      <td className="py-2 pr-3 font-mono text-xs">{dash(a.dst_ip)}</td>
                      <td className="py-2">{a.action_taken === "blocked" ? t("blocked") : t("alert")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="mt-3 text-xs text-muted-foreground"><Link href="/ips/logs" className="text-primary underline-offset-4 hover:underline">{t("See all IPS alerts")}</Link></p>
        </CardContent>
      </Card>
      <AlertDetail alert={detail} all={alerts} onClose={() => setDetail(null)} onChanged={load} />
    </div>
  );
}

export function Stat({ label, value, tone, hint }: { label: string; value: string; tone: "ok" | "warn" | "alert"; hint?: string }) {
  const c = tone === "ok" ? "text-emerald-700 dark:text-emerald-400" : tone === "warn" ? "text-amber-700 dark:text-amber-400" : "text-rose-600 dark:text-rose-400";
  const dot = tone === "ok" ? "bg-emerald-500" : tone === "warn" ? "bg-amber-500" : "bg-rose-500";
  return (
    <Card><CardContent className="p-4">
      <p className="flex items-center gap-2 text-xs font-medium text-muted-foreground"><span className={`h-2 w-2 flex-none rounded-full ${dot}`} aria-hidden="true" />{label}</p>
      <p className={`mt-1.5 text-2xl font-semibold tracking-tight tabular-nums ${c}`}>{value}</p>
      {hint && <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>}
    </CardContent></Card>
  );
}

export { fmtTime };
