"use client";

import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import FixBanner from "@/components/FixBanner";
import { useI18n } from "@/lib/i18n";

type Entry = { family: string; protocol: string; state: string; timeout: number; src_ip: string; src_port: number | null; dst_ip: string; dst_port: number | null; packets: number; bytes: number };
type Resp = { available: boolean; total_count: number; returned_count: number; entries: Entry[]; note: string | null };
const bytes = (n: number) => { const u = ["B", "KB", "MB", "GB"]; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${u[i]}`; };

export default function StatesPage() {
  const { t } = useI18n();
  const [data, setData] = useState<Resp | null>(null);
  const [search, setSearch] = useState("");
  const [proto, setProto] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    const q = new URLSearchParams({ limit: "200" });
    if (search.trim()) q.set("search", search.trim());
    if (proto) q.set("proto", proto);
    try { const r = await fetch(`/intel/flows?${q}`, { cache: "no-store" }); if (!r.ok) throw new Error(`HTTP ${r.status}`); setData(await r.json() as Resp); setError(""); } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, [search, proto]);
  useEffect(() => { const id = setTimeout(load, 250); return () => clearTimeout(id); }, [load]);

  return (
    <div className="space-y-6">
      <PageHeader title={t("States")} subtitle={t("Active connections tracked by the kernel (conntrack).")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} />
      <FixBanner />
      {data && !data.available && <div role="note" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">{t("The connection table is not readable by this service.")} {data.note}</div>}
      <Card><CardContent className="p-0">
        <div className="flex flex-wrap items-center gap-3 border-b border-border p-3">
          <div className="relative min-w-[220px] flex-1"><Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input className="pl-9" placeholder={t("Filter by address or port")} value={search} onChange={(e) => setSearch(e.target.value)} aria-label={t("Filter by address or port")} /></div>
          <select className={`${fieldClass} !w-32`} value={proto} onChange={(e) => setProto(e.target.value)} aria-label={t("Protocol")}><option value="">{t("All")}</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select>
          {data && <span className="text-xs text-muted-foreground">{t("{a} of {b}", { a: data.returned_count, b: data.total_count })}</span>}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="px-4 py-2.5 font-medium">{t("Protocol")}</th><th className="px-3 py-2.5 font-medium">{t("Source")}</th><th className="px-3 py-2.5 font-medium">{t("Destination")}</th>
              <th className="px-3 py-2.5 font-medium">{t("State")}</th><th className="px-3 py-2.5 text-right font-medium">{t("Timeout")}</th><th className="px-4 py-2.5 text-right font-medium">{t("Traffic")}</th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {data?.entries.map((e, i) => (
                <tr key={i}>
                  <td className="px-4 py-2 uppercase">{e.protocol}</td>
                  <td className="px-3 py-2 tabular-nums">{e.src_ip}{e.src_port ? `:${e.src_port}` : ""}</td>
                  <td className="px-3 py-2 tabular-nums">{e.dst_ip}{e.dst_port ? `:${e.dst_port}` : ""}</td>
                  <td className="px-3 py-2">{e.state}</td><td className="px-3 py-2 text-right tabular-nums">{e.timeout}s</td>
                  <td className="px-4 py-2 text-right tabular-nums">{bytes(e.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data && data.entries.length === 0 && <p className="px-6 py-12 text-center text-sm text-muted-foreground">{t("No connections to show.")}</p>}
        </div>
      </CardContent></Card>
    </div>
  );
}
