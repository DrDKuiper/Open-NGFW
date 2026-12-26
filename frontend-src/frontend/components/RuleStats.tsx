"use client";

import { useEffect, useRef, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Button } from "@/components/ui/button";
import { Stats, size } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

export type Point = { time: string; up: number; down: number; pup: number; pdown: number };
// Taxa por regra, calculada entre duas leituras do agente (5 s). Fica na página, para trocar de aba não perder o histórico.
export function useRuleRates(id: string, stats: Stats | null) {
  const { locale } = useI18n();
  const last = useRef<{ at: number; o: [number, number]; r: [number, number] } | null>(null);
  const [points, setPoints] = useState<Point[]>([]);
  useEffect(() => { last.current = null; setPoints([]); }, [id]);
  useEffect(() => {
    const o = stats?.counters[`r${id}_o`]; if (!stats || !o) return;
    const r = stats.counters[`r${id}_r`] ?? [0, 0], p = last.current;
    if (p && stats.at <= p.at) return;
    last.current = { at: stats.at, o, r };
    if (!p) return;
    const s = stats.at - p.at, d = (a: number, b: number) => Math.max(0, (a - b) / s);
    setPoints((x) => [...x.slice(-119), { time: new Date(stats.at * 1000).toLocaleTimeString(locale), up: d(o[1], p.o[1]) * 8, down: d(r[1], p.r[1]) * 8, pup: d(o[0], p.o[0]), pdown: d(r[0], p.r[0]) }]);
  }, [id, stats, locale]);
  return points;
}
const step = (n: number, u: string) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} G${u}` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} M${u}` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} k${u}` : `${n >= 10 || n === 0 ? Math.round(n) : n.toFixed(1)} ${u}`);
export const bps = (n: number) => step(n, "b/s");
const pps = (n: number) => step(n, "p/s");

function Plot({ title, data, a, b, fmt }: { title: string; data: Point[]; a: keyof Point; b: keyof Point; fmt: (n: number) => string }) {
  const { t } = useI18n(); const tick = { fontSize: 11, fill: "hsl(var(--muted-foreground))" };
  return (
    <figure>
      <figcaption className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm font-medium">{title}
        <span className="flex gap-4 text-xs font-normal text-muted-foreground">{([["--serie-out", "Sent"], ["--serie-in", "Received"]] as const).map(([c, l]) => <span key={c} className="flex items-center gap-1.5"><span className="h-0.5 w-4" style={{ background: `var(${c})` }} />{t(l)}</span>)}</span></figcaption>
      <div className="h-44">{data.length < 2 ? <p className="flex h-full items-center justify-center rounded-md border border-dashed border-border px-4 text-center text-[13px] text-muted-foreground">{t("Collecting: the first points appear in about 10 seconds.")}</p> :
        <ResponsiveContainer width="100%" height="100%"><AreaChart data={data} margin={{ left: 0, right: 4, top: 6, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke="hsl(var(--border))" />
          <XAxis dataKey="time" tick={tick} tickLine={false} axisLine={false} minTickGap={70} />
          <YAxis width={72} tickFormatter={fmt} tick={tick} tickLine={false} axisLine={false} />
          <Tooltip contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 6, fontSize: 12, color: "hsl(var(--popover-foreground))" }} itemStyle={{ color: "hsl(var(--popover-foreground))" }} formatter={(v: number, n: string) => [fmt(v), n]} />
          <Area isAnimationActive={false} type="monotone" dataKey={a} name={t("Sent")} stroke="var(--serie-out)" strokeWidth={2} fill="var(--serie-out)" fillOpacity={0.1} />
          <Area isAnimationActive={false} type="monotone" dataKey={b} name={t("Received")} stroke="var(--serie-in)" strokeWidth={2} fill="var(--serie-in)" fillOpacity={0.1} />
        </AreaChart></ResponsiveContainer>}</div>
    </figure>
  );
}

export default function RuleStats({ id, stats, points, onReset }: { id: string; stats: Stats | null; points: Point[]; onReset: () => Promise<void> }) {
  const { t, locale } = useI18n();
  const [busy, setBusy] = useState(false);
  const o = stats?.counters[`r${id}_o`], r = stats?.counters[`r${id}_r`], now = points[points.length - 1], since = stats?.since?.[`r${id}_o`];
  if (!stats) return <p className="p-5 text-sm text-muted-foreground">{t("Loading…")}</p>;
  if (!o) return <p className="p-5 text-sm text-muted-foreground">{t("No counter yet: they start when the enabled rule is applied to the gateway.")}</p>;
  const n = (v?: number) => (v ?? 0).toLocaleString(locale);
  return (
    <div className="space-y-6 p-5">
      <table data-nostack className="w-full max-w-xl text-sm">
        <thead><tr className="border-b border-border text-xs text-muted-foreground"><th className="py-2 text-left font-medium"><span className="sr-only">{t("Measure")}</span></th><th className="px-2 py-2 text-right font-medium">{t("Sent")}</th><th className="py-2 text-right font-medium">{t("Received")}</th></tr></thead>
        <tbody className="divide-y divide-border tabular-nums">{([["Bytes", size(o[1]), size(r?.[1] ?? 0)], ["Packets", n(o[0]), n(r?.[0])], ["Rate now", now ? bps(now.up) : "—", now ? bps(now.down) : "—"], ["Packets per second", now ? pps(now.pup) : "—", now ? pps(now.pdown) : "—"]] as const).map(([k, a, b]) => <tr key={k}><th scope="row" className="py-2 text-left font-normal text-muted-foreground">{t(k)}</th><td className="px-2 py-2 text-right font-medium">{a}</td><td className="py-2 text-right font-medium">{b}</td></tr>)}</tbody>
      </table>
      <div className="flex flex-wrap items-center gap-3 text-[13px] text-muted-foreground"><Button type="button" size="sm" variant="outline" disabled={busy} onClick={async () => { setBusy(true); try { await onReset(); } finally { setBusy(false); } }}>{t("Reset counters")}</Button>{since ? t("Counting since {when}.", { when: new Date(since * 1000).toLocaleString(locale) }) : t("Counting since the rule was first applied.")}</div>
      <Plot title={t("Traffic")} data={points} a="up" b="down" fmt={bps} />
      <Plot title={t("Packets")} data={points} a="pup" b="pdown" fmt={pps} />
      <p className="text-[13px] text-muted-foreground">{t("The charts show the last 10 minutes and are kept only while this page is open.")}</p>
    </div>
  );
}
