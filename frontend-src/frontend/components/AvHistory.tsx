"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { RefreshCw, Search } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { AvItem, avHistory, errText, kb } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

const RES: Record<string, string> = {
  infected: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  clean: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
  error: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
};

// Histórico das verificações do ClamAV (últimas 100). onlyInfected = visão de detecções.
export default function AvHistory({ title, subtitle, onlyInfected }: { title: string; subtitle: string; onlyInfected?: boolean }) {
  const { t, locale } = useI18n();
  const [items, setItems] = useState<AvItem[]>([]);
  const [q, setQ] = useState("");
  const [res, setRes] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try { setItems(await avHistory()); setError(""); } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const shown = useMemo(() => {
    const f = q.trim().toLowerCase();
    return items.filter((i) => (onlyInfected ? i.result === "infected" : !res || i.result === res) && (!f || i.name.toLowerCase().includes(f) || (i.signature ?? "").toLowerCase().includes(f)));
  }, [items, q, res, onlyInfected]);

  return (
    <div className="space-y-6">
      <PageHeader title={t(title)} subtitle={t(subtitle)}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} />
      <div className="flex flex-wrap gap-2">
        <div className="relative w-full max-w-sm"><Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input id="av-q" className="pl-9" placeholder={t("Search file or signature")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Search file or signature")} /></div>
        {!onlyInfected && (
          <select id="av-res" className={`${fieldClass} !w-auto`} value={res} onChange={(e) => setRes(e.target.value)} aria-label={t("Result")}>
            <option value="">{t("All results")}</option>
            <option value="infected">{t("infected")}</option>
            <option value="clean">{t("clean")}</option>
            <option value="error">{t("error")}</option>
          </select>
        )}
      </div>
      <Card><CardContent className="p-0">
        {shown.length === 0 ? (
          <div className="py-10 text-center text-sm text-muted-foreground">
            <p>{loading ? t("Loading…") : onlyInfected ? t("No infected file detected.") : items.length ? t("No scan matches the filters.") : t("No scans yet.")}</p>
            {!loading && <p className="mt-2"><Link href="/antivirus" className="text-primary underline-offset-4 hover:underline">{t("Scan a file")}</Link></p>}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="px-4 py-2 font-medium">{t("Time")}</th><th className="px-3 py-2 font-medium">{t("File")}</th><th className="px-3 py-2 text-right font-medium">{t("Size")}</th><th className="px-3 py-2 font-medium">{t("Result")}</th><th className="px-4 py-2 font-medium">{t("Signature")}</th></tr></thead>
              <tbody>
                {shown.map((i, n) => (
                  <tr key={n} className="border-b border-border/60 last:border-0">
                    <td className="whitespace-nowrap px-4 py-2 tabular-nums text-muted-foreground">{new Date(i.time).toLocaleString(locale)}</td>
                    <td className="max-w-[280px] truncate px-3 py-2" title={i.name}>{i.name || "—"}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-right tabular-nums">{kb(i.size)}</td>
                    <td className="px-3 py-2"><span className={`rounded px-1.5 py-0.5 text-xs font-medium ${RES[i.result] ?? ""}`}>{t(i.result)}</span></td>
                    <td className="px-4 py-2 font-mono text-xs">{i.signature ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent></Card>
      <p className="text-xs text-muted-foreground">{t("The panel keeps the last 100 scans of files sent to it. Traffic passing through the gateway is not scanned by the antivirus.")}</p>
    </div>
  );
}
