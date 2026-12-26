"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { IpfixSankey, SeverityDonut, SkeletonBlock } from "@/components/charts/SocCharts";
import { size } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";
import type { Flow, FlowPoint, FlowTriple, Top } from "@/lib/logs-db";

type Data = { last: number; total: Top; src: Top[]; dst: Top[]; ports: Top[]; protos?: Top[]; series?: FlowPoint[]; triples?: FlowTriple[]; flows: Flow[] };
const PERIODS: [number, string][] = [[15, "Last 15 minutes"], [60, "Last hour"], [1440, "Last 24 hours"], [10080, "Last 7 days"]];
const PROTO_COLORS = ["#3b82f6", "#06b6d4", "#10b981", "#f59e0b", "#6366f1", "#64748b"];
const isV4 = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);

export default function FlowsPage() {
  const { t, locale } = useI18n();
  const [minutes, setMinutes] = useState(60);
  const [ip, setIp] = useState("");
  const [d, setD] = useState<Data | null>(null);
  const [error, setError] = useState("");
  const q = isV4(ip.trim()) ? ip.trim() : "";

  const load = useCallback(async () => {
    const r = await fetch(`/intel/netflow?minutes=${minutes}&ip=${q}`, { cache: "no-store" }).catch(() => null);
    if (r?.ok) { setD(await r.json()); setError(""); } else setError(t("The flow database did not answer."));
  }, [minutes, q, t]);
  useEffect(() => { load(); const i = setInterval(load, 15_000); return () => clearInterval(i); }, [load]);

  const n = (v: number) => v.toLocaleString(locale);
  const chartSeries = useMemo(
    () => (d?.series ?? []).map((p) => ({
      time: new Date(p.ms).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" }),
      mb: Number((p.bytes / (1024 * 1024)).toFixed(2)),
      flows: p.n,
    })),
    [d, locale],
  );
  const protoSlices = useMemo(
    () => (d?.protos ?? []).map((p, i) => ({ name: p.k || "Outro", value: p.n, color: PROTO_COLORS[i % PROTO_COLORS.length] })),
    [d],
  );

  const top = (title: string, list: Top[], pick: boolean) => (
    <Card className="p-4"><h2 className="mb-2.5 text-sm font-semibold">{t(title)}</h2>
      {list.length === 0 ? <p className="text-[13px] text-muted-foreground">{t("Nothing in this period.")}</p> : <ul className="space-y-2">{list.map((x) => (
        <li key={x.k} className="text-[13px]"><div className="flex items-baseline justify-between gap-2">{pick ? <button className="min-w-0 truncate text-left font-mono text-xs underline-offset-2 hover:underline" onClick={() => setIp(x.k)}>{x.k}</button> : <span className="min-w-0 truncate">{x.k}</span>}<span className="flex-none tabular-nums text-muted-foreground">{size(x.bytes)}</span></div>
          <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted"><div className="h-full rounded-full bg-primary transition-[width] duration-500 ease-out motion-reduce:transition-none" style={{ width: `${Math.max(2, (100 * x.bytes) / (list[0].bytes || 1))}%` }} /></div></li>))}</ul>}
    </Card>);

  return (
    <div className="space-y-4">
      <PageHeader title={t("Flows")} subtitle={t("Who talked to whom through the border router, as it reports by IPFIX.")} />
      <Alerts error={error} />
      {d && !d.last && <Card className="p-5 text-sm"><h2 className="font-semibold">{t("No flow received yet")}</h2><p className="mt-1 text-muted-foreground">{t("The collector is listening on UDP 4739, only for the border router. On the router (RouterOS), run:")}</p>
        <pre className="mt-3 overflow-x-auto rounded-md bg-muted p-3 text-[13px]">{"/ip traffic-flow set enabled=yes\n/ip traffic-flow target add dst-address=10.0.0.1 port=4739 version=ipfix"}</pre></Card>}

      <div className="flex flex-wrap items-center gap-2">
        <select className={`${fieldClass} !w-auto`} aria-label={t("Period")} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>{PERIODS.map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}</select>
        <Input className="h-9 w-full text-base sm:w-64 sm:text-sm" value={ip} onChange={(e) => setIp(e.target.value)} placeholder={t("Filter by IP")} aria-label={t("Filter by IP")} />
        {q && <button type="button" onClick={() => setIp("")} className="text-xs font-medium text-primary hover:underline">{t("Clear")}</button>}
        {d && <span className="text-[13px] tabular-nums text-muted-foreground">{t("{n} flows, {s}", { n: n(d.total.n), s: size(d.total.bytes) })}{d.last > 0 && ` · ${t("last received {when}", { when: new Date(d.last).toLocaleString(locale) })}`}</span>}
      </div>

      <Card className="p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">Mapa de fluxos IPFIX (Origens → Porta → Destinos)</h2>
            <p className="text-xs text-muted-foreground">Agregação por volume de bytes dos maiores fluxos no período selecionado.</p>
          </div>
          {d && <span className="rounded-full border border-border bg-muted/50 px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-muted-foreground">{n(d.triples?.length ?? 0)} rotas principais</span>}
        </div>
        {!d ? <SkeletonBlock className="h-56 w-full" /> : <IpfixSankey triples={d.triples ?? []} onPickIp={(addr) => setIp(addr)} />}
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="p-4 lg:col-span-2">
          <h2 className="mb-2 text-sm font-semibold">Volume de tráfego no período</h2>
          <div className="h-48">
            {!d ? (
              <SkeletonBlock className="h-full w-full" />
            ) : chartSeries.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartSeries} margin={{ left: 0, right: 8, top: 6, bottom: 0 }}>
                  <defs>
                    <linearGradient id="ipfix-vol" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.32} />
                      <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid vertical={false} stroke="hsl(var(--border))" />
                  <XAxis dataKey="time" tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} minTickGap={40} />
                  <YAxis width={50} tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} tickFormatter={(v: number) => `${v}M`} />
                  <Tooltip contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12, color: "hsl(var(--popover-foreground))" }} formatter={(v: number, name: string) => [name === "mb" ? `${v.toLocaleString(locale)} MB` : n(v), name === "mb" ? "Volume" : "Fluxos"]} />
                  <Area type="monotone" dataKey="mb" stroke="#3b82f6" strokeWidth={2} fill="url(#ipfix-vol)" isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-border text-xs text-muted-foreground">{t("Nothing in this period.")}</div>
            )}
          </div>
        </Card>
        <Card className="p-4">
          <h2 className="mb-3 text-sm font-semibold">Protocolos</h2>
          {!d ? (
            <SkeletonBlock className="h-36 w-full" />
          ) : (
            <SeverityDonut size={126} centerValue={n(d.total.n)} centerLabel="fluxos" data={protoSlices} emptyText={t("Nothing in this period.")} />
          )}
        </Card>
      </div>

      {d && <div className="grid gap-4 lg:grid-cols-3">{top("Top sources", d.src, true)}{top("Top destinations", d.dst, true)}{top("Top destination ports", d.ports, false)}</div>}
      {d && d.flows.length > 0 && <Card><div className="overflow-x-auto"><table className="w-full min-w-[760px] text-[13px]">
        <thead className="bg-muted/25"><tr className="border-b border-border text-left text-xs text-muted-foreground">{["Time", "Source", "Destination", "Protocol", "Translated", "Packets", "Bytes"].map((h) => <th key={h} className="px-3 py-2.5 font-medium">{t(h)}</th>)}</tr></thead>
        <tbody className="divide-y divide-border/80 tabular-nums">{d.flows.map((f, i) => (
          <tr key={i} className="transition-colors hover:bg-muted/40"><td className="whitespace-nowrap px-3 py-2">{new Date(f.ms).toLocaleTimeString(locale)}</td><td className="px-3 py-2 font-mono text-xs">{f.src}:{f.sport}</td><td className="px-3 py-2 font-mono text-xs">{f.dst}:{f.dport}</td><td className="px-3 py-2">{f.proto}</td>
            <td className="px-3 py-2 text-muted-foreground">{[f.nsrc && f.nsrc !== f.src ? `${t("source")} ${f.nsrc}` : "", f.ndst && f.ndst !== f.dst ? `${t("destination")} ${f.ndst}` : ""].filter(Boolean).join(" · ") || "—"}</td><td className="px-3 py-2">{n(f.packets)}</td><td className="px-3 py-2">{size(f.bytes)}</td></tr>))}</tbody>
      </table></div></Card>}
    </div>
  );
}
