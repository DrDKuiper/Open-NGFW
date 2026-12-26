"use client";

import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alerts, PageHeader } from "@/components/crud";
import { Stat } from "@/components/IpsGroup";
import { http } from "@/lib/http";
import { errText, kb } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Cfg = { hostname: string; os: string; kernel: string; firmware_version: string; system_time: string; timezone: string };
type Met = { cpu_usage: number; memory_usage: number; memory_used_mb: number; memory_total_mb: number; disk_usage: number; disk_free_gb: number; load_1m: number; load_5m: number; load_15m: number; uptime_human: string; active_connections: number; wan_ip: string; interfaces: { name: string; rx_bytes: number; tx_bytes: number; rx_packets: number; tx_packets: number; rx_errors: number; tx_errors: number }[] };

// Dados reais do sistema. Campos fixos de exemplo do backend (número de série, local, contato) não são mostrados.
export default function SystemPage() {
  const { t, locale } = useI18n();
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [met, setMet] = useState<Met | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { const [c, m] = await Promise.all([http<Cfg>("/system/config"), http<Met>("/system/metrics")]); setCfg(c); setMet(m); setError(""); } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); const i = setInterval(load, 15000); return () => clearInterval(i); }, [load]);
  const row = (k: string, v: React.ReactNode) => <div className="grid grid-cols-[160px_1fr] gap-3 border-b border-border/60 py-2 text-sm last:border-0"><dt className="text-muted-foreground">{t(k)}</dt><dd className="min-w-0 break-words">{v}</dd></div>;
  const gb = (mb: number) => `${(mb / 1024).toFixed(1)} GB`;
  return (
    <div className="space-y-6">
      <PageHeader title={t("System")} subtitle={t("Identity and live resources of this gateway.")}><Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button></PageHeader>
      <Alerts error={error} />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label={t("CPU")} value={met ? `${met.cpu_usage.toFixed(0)}%` : "—"} tone={met && met.cpu_usage > 85 ? "warn" : "ok"} hint={met ? t("load {a} / {b} / {c}", { a: met.load_1m.toFixed(2), b: met.load_5m.toFixed(2), c: met.load_15m.toFixed(2) }) : undefined} />
        <Stat label={t("Memory")} value={met ? `${met.memory_usage.toFixed(0)}%` : "—"} tone={met && met.memory_usage > 90 ? "warn" : "ok"} hint={met ? `${gb(met.memory_used_mb)} / ${gb(met.memory_total_mb)}` : undefined} />
        <Stat label={t("Disk")} value={met ? `${met.disk_usage.toFixed(0)}%` : "—"} tone={met && met.disk_usage > 85 ? "warn" : "ok"} hint={met ? t("{n} GB free", { n: met.disk_free_gb.toFixed(1) }) : undefined} />
        <Stat label={t("Uptime")} value={met?.uptime_human ?? "—"} tone="ok" hint={met ? t("{n} open connections", { n: met.active_connections }) : undefined} />
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <Card><CardHeader className="pb-2"><CardTitle className="text-base">{t("Identity")}</CardTitle></CardHeader><CardContent><dl>
          {row("Hostname", cfg?.hostname ?? "—")}
          {row("Address", <span className="font-mono">{met?.wan_ip ?? "—"}</span>)}
          {row("Operating system", cfg?.os ?? "—")}
          {row("Kernel", cfg?.kernel ?? "—")}
          {row("Open-NGFW", cfg?.firmware_version ?? "—")}
          {row("System time", cfg ? `${new Date(cfg.system_time).toLocaleString(locale)} (${cfg.timezone})` : "—")}
        </dl></CardContent></Card>
        <Card><CardHeader className="pb-2"><CardTitle className="text-base">{t("Network interfaces")}</CardTitle></CardHeader><CardContent className="p-0">
          <table className="w-full text-sm"><thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="px-6 py-2 font-medium">{t("Interface")}</th><th className="px-3 py-2 text-right font-medium">{t("Received")}</th><th className="px-3 py-2 text-right font-medium">{t("Sent")}</th><th className="px-6 py-2 text-right font-medium">{t("Errors")}</th></tr></thead>
            <tbody className="divide-y divide-border">{met?.interfaces.map((i) => <tr key={i.name}><td className="px-6 py-2 font-medium">{i.name}</td><td className="px-3 py-2 text-right tabular-nums">{kb(i.rx_bytes)}</td><td className="px-3 py-2 text-right tabular-nums">{kb(i.tx_bytes)}</td><td className="px-6 py-2 text-right tabular-nums">{i.rx_errors + i.tx_errors}</td></tr>)}</tbody></table>
        </CardContent></Card>
      </div>
    </div>
  );
}
