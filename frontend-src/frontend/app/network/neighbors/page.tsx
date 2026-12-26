"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { useIntel } from "@/lib/intel";
import { useI18n } from "@/lib/i18n";

type Row = { ip: string; dev: string; mac: string | null; state: string; router: boolean };
const STATE: Record<string, string> = { REACHABLE: "Reachable", STALE: "Not used recently", DELAY: "Checking", PROBE: "Checking", FAILED: "Did not answer", INCOMPLETE: "Did not answer", PERMANENT: "Static", NOARP: "No ARP" };
const LIMIT = 200;

export default function NeighborsPage() {
  const { t, locale } = useI18n();
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [dev, setDev] = useState("");
  const [all, setAll] = useState(false);
  const load = useCallback(async () => {
    try {
      const r = await fetch("/intel/neighbors", { cache: "no-store" });
      const d = await r.json();
      if (!r.ok || !d.available) throw new Error(t("The neighbor table could not be read."));
      setRows(d.rows); setError("");
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, [t]);
  useEffect(() => { load(); }, [load]);
  const known = useMemo(() => (rows ?? []).filter((r) => all || r.mac), [rows, all]);
  const intel = useIntel(useMemo(() => known.slice(0, 500).map((r) => r.ip), [known]), { locale });
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return known.filter((r) => (!dev || r.dev === dev) && (!s || `${r.ip} ${r.mac ?? ""} ${intel[r.ip]?.local?.hostname ?? ""} ${intel[r.ip]?.local?.vendor ?? ""}`.toLowerCase().includes(s)));
  }, [known, q, dev, intel]);
  const devs = useMemo(() => Array.from(new Set((rows ?? []).map((r) => r.dev))).sort(), [rows]);

  return (
    <div className="space-y-5">
      <PageHeader title={t("Neighbors (ARP/NDP)")} subtitle={t("Machines this gateway has seen directly on its networks, from the kernel table.")}><Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button></PageHeader>
      <Alerts error={error} />
      <div className="flex flex-wrap items-center gap-3">
        <Input className="w-full text-base sm:w-72 sm:text-sm" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Search by address, MAC or name")} aria-label={t("Search by address, MAC or name")} />
        <select className={`${fieldClass} !w-auto`} value={dev} onChange={(e) => setDev(e.target.value)} aria-label={t("Interface")}><option value="">{t("All interfaces")}</option>{devs.map((d) => <option key={d}>{d}</option>)}</select>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />{t("Include addresses that did not answer")}</label>
        <span className="ml-auto text-xs text-muted-foreground">{t("{n} entries", { n: shown.length })}{shown.length > LIMIT ? ` · ${t("showing {n}", { n: LIMIT })}` : ""}</span>
      </div>
      <Card className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-sm">
          <thead><tr className="border-b border-border bg-muted/50 text-left text-xs text-muted-foreground"><th className="px-4 py-2 font-medium">{t("Address")}</th><th className="px-3 py-2 font-medium">{t("Name")}</th><th className="px-3 py-2 font-medium">MAC</th><th className="px-3 py-2 font-medium">{t("Manufacturer")}</th><th className="px-3 py-2 font-medium">{t("Interface")}</th><th className="px-4 py-2 font-medium">{t("State")}</th></tr></thead>
          <tbody className="divide-y divide-border">{shown.slice(0, LIMIT).map((r) => (
            <tr key={`${r.dev}-${r.ip}`}><td className="px-4 py-1.5 font-mono text-[13px]">{r.ip}</td><td className="max-w-64 truncate px-3 py-1.5">{intel[r.ip]?.local?.hostname ?? "—"}</td><td className="px-3 py-1.5 font-mono text-[13px]">{r.mac ?? "—"}</td><td className="max-w-56 truncate px-3 py-1.5">{intel[r.ip]?.local?.vendor ?? "—"}</td><td className="px-3 py-1.5">{r.dev}</td><td className="px-4 py-1.5 text-muted-foreground">{t(STATE[r.state] ?? r.state)}{r.router ? ` · ${t("router")}` : ""}</td></tr>
          ))}</tbody>
        </table>
        {shown.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{rows ? t("No entry found.") : t("Loading…")}</p>}
      </Card>
    </div>
  );
}
