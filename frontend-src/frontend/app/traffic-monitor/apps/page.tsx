"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { SeverityDonut, SkeletonBlock } from "@/components/charts/SocCharts";
import { errText } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type AppRow = { app: string; category: string; risk: "low" | "medium" | "high"; hits: number; bytes: number; hosts: number; sample_hosts: string[]; domains: string[] };
type CatRow = { category: string; hits: number; bytes: number; app_count: number };
type Resp = { available: boolean; hours: number; apps: AppRow[]; categories: CatRow[]; doh_hosts: string[] };

const RISK_STYLE = {
  high: "bg-rose-600/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
  medium: "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/30",
  low: "bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/30",
};
const RISK_LABEL = { high: "Alto", medium: "Médio", low: "Baixo" };

export default function AppIdPage() {
  const { locale } = useI18n();
  const [hours, setHours] = useState(24);
  const [cat, setCat] = useState("");
  const [risk, setRisk] = useState("");
  const [data, setData] = useState<Resp | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const r = await fetch(`/intel/appid?hours=${hours}`, { cache: "no-store" });
      const j = (await r.json()) as Resp;
      setData(j);
      setError(j.available ? "" : "Banco de logs (ClickHouse) indisponível para análise App-ID.");
    } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, [hours]);
  useEffect(() => { load(); }, [load]);

  const shown = useMemo(() => (data?.apps ?? []).filter((a) => (!cat || a.category === cat) && (!risk || a.risk === risk)), [data, cat, risk]);
  const maxHits = Math.max(1, ...shown.map((a) => a.hits));
  const riskSlices = useMemo(() => {
    const out = { high: 0, medium: 0, low: 0 };
    for (const a of data?.apps ?? []) out[a.risk] += a.hits;
    return [
      { name: "Alto", value: out.high, color: "#f43f5e" },
      { name: "Médio", value: out.medium, color: "#f59e0b" },
      { name: "Baixo", value: out.low, color: "#10b981" },
    ];
  }, [data]);
  const totalHits = riskSlices.reduce((a, b) => a + b.value, 0);
  const topCats = useMemo(() => (data?.categories ?? []).slice(0, 8), [data]);

  return (
    <div className="space-y-5">
      <PageHeader title="App-ID (Camada 7)" subtitle="Identificação passiva de aplicações e categorias por SNI/HTTP sem descriptografar TLS.">
        <select className={`${fieldClass} !w-36`} value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Janela">
          <option value={6}>Últimas 6 h</option>
          <option value={24}>Últimas 24 h</option>
          <option value={72}>Últimos 3 dias</option>
        </select>
        <Button variant="outline" size="sm" onClick={load} disabled={loading}><RefreshCw className="mr-2 h-3.5 w-3.5" />Atualizar</Button>
      </PageHeader>
      <Alerts error={error} />

      {!!data?.doh_hosts.length && (
        <div role="note" className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">
          {data.doh_hosts.length} host(s) interno(s) acessaram servidores de DNS cifrado (DoH): {data.doh_hosts.slice(0, 8).join(", ")}.{" "}
          <Link href="/web-filter/antidoh" className="font-medium underline">Configurar Anti-DoH</Link>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="p-4 lg:col-span-2">
          <h2 className="mb-2 text-[13px] font-semibold">Top categorias (Camada 7)</h2>
          <div className="h-52">
            {!data ? (
              <SkeletonBlock className="h-full w-full" />
            ) : topCats.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={topCats} layout="vertical" margin={{ left: 10, right: 16, top: 4, bottom: 4 }}>
                  <CartesianGrid horizontal={false} stroke="hsl(var(--border))" />
                  <XAxis type="number" tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="category" width={120} tick={{ fontSize: 11, fill: "hsl(var(--foreground))" }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12, color: "hsl(var(--popover-foreground))" }} formatter={(v: unknown) => [Number(v).toLocaleString(locale), "Acessos"]} />
                  <Bar dataKey="hits" fill="#3b82f6" radius={[0, 4, 4, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-border text-xs text-muted-foreground">Sem categorias registradas nesta janela.</div>
            )}
          </div>
        </Card>
        <Card className="p-4">
          <h2 className="mb-3 text-[13px] font-semibold">Distribuição por risco</h2>
          {!data ? (
            <SkeletonBlock className="h-36 w-full" />
          ) : (
            <SeverityDonut size={126} centerValue={totalHits.toLocaleString(locale)} centerLabel="acessos" data={riskSlices} />
          )}
        </Card>
      </div>

      {!!data?.categories.length && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant={!cat ? "default" : "outline"} onClick={() => setCat("")}>Todas as categorias</Button>
          {data.categories.slice(0, 12).map((c) => (
            <Button key={c.category} size="sm" variant={cat === c.category ? "default" : "outline"} onClick={() => setCat(cat === c.category ? "" : c.category)}>
              {c.category} ({c.hits.toLocaleString(locale)})
            </Button>
          ))}
          <select className={`${fieldClass} !w-36`} value={risk} onChange={(e) => setRisk(e.target.value)} aria-label="Risco">
            <option value="">Qualquer risco</option>
            <option value="high">Risco alto</option>
            <option value="medium">Risco médio</option>
            <option value="low">Risco baixo</option>
          </select>
        </div>
      )}

      <Card className="relative overflow-x-auto">
        <table className="w-full min-w-[760px] text-sm">
          <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
            <th className="px-4 py-2.5 font-medium">Aplicação</th><th className="px-3 py-2.5 font-medium">Categoria</th>
            <th className="px-3 py-2.5 font-medium">Risco</th><th className="px-3 py-2.5 font-medium">Acessos</th>
            <th className="px-3 py-2.5 font-medium">Hosts</th><th className="px-4 py-2.5 font-medium">Domínios</th>
          </tr></thead>
          <tbody className="divide-y divide-border">
            {shown.map((a) => (
              <tr key={a.app}>
                <td className="px-4 py-3 font-medium">
                  {a.app}
                  <div className="mt-1 h-1.5 w-36 overflow-hidden rounded-full bg-muted">
                    <div className="h-full rounded-full bg-primary transition-[width] duration-500 ease-out motion-reduce:transition-none" style={{ width: `${Math.max(3, Math.round((a.hits / maxHits) * 100))}%` }} />
                  </div>
                </td>
                <td className="px-3 py-3 text-muted-foreground">{a.category}</td>
                <td className="px-3 py-3"><span className={`inline-flex rounded border px-2 py-0.5 text-xs font-medium ${RISK_STYLE[a.risk]}`}>{RISK_LABEL[a.risk]}</span></td>
                <td className="px-3 py-3 tabular-nums">{a.hits.toLocaleString(locale)}</td>
                <td className="px-3 py-3 tabular-nums" title={a.sample_hosts.join(", ")}>{a.hosts}</td>
                <td className="max-w-[240px] truncate px-4 py-3 text-xs text-muted-foreground" title={a.domains.join(", ")}>{a.domains.slice(0, 3).join(", ")}</td>
              </tr>
            ))}
            {!loading && !shown.length && <tr><td colSpan={6} className="px-4 py-10 text-center text-muted-foreground">Nenhuma aplicação registrada nesta janela.</td></tr>}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
