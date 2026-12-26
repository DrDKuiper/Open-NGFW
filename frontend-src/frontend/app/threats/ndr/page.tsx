"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, ShieldAlert } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent } from "@/components/ui/card";
import { RadialGauge, SeverityDonut } from "@/components/charts/SocCharts";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { putJson, useApply } from "@/components/ApplyNote";
import { errText } from "@/lib/engines";
import { flag } from "@/lib/intel";
import { useI18n } from "@/lib/i18n";

type Intel = { scope: string; cc: string | null; org: string | null; local?: { hostname: string | null; vendor: string | null; vlan: string | null } | null };
type RiskHost = { ip: string; score: number; level: "critical" | "high" | "medium" | "low"; beacons: number; exfil: number; scans: number; ips_crit: number; ips_high: number; virus: number; threats: number; last: number; reasons: string[]; intel: Intel | null };
type BeaconRow = { src: string; dst: string; dport: number; count: number; avg_sec: number; cv: number; span_sec: number; last: number; dst_org?: string | null; dst_cc?: string | null };
type ExfilRow = { src: string; recent_bytes: number; baseline_bytes: number; ratio: number; source: "flows" | "events" };
type ScanRow = { src: string; dst_count: number; denied_ports: number; total_events: number; last: number };
type Report = {
  available: boolean; hours: number; quarantined: string[];
  summary: { hosts_at_risk: number; critical: number; beacons: number; exfil: number; scans: number };
  hosts: RiskHost[]; beacons: BeaconRow[]; exfil: ExfilRow[]; scans: ScanRow[];
};
type QCfg = { enabled: boolean; auto: boolean; auto_score: number; auto_hours: number; protected: string[]; remediation: string[]; hosts: { target: string; kind: "ip" | "mac"; reason: string; added_at: number; expires_at: number | null; by: string }[] };

const fmtBytes = (b: number) => {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let v = b;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i >= 2 ? 1 : 0)} ${u[i]}`;
};
const LVL: Record<RiskHost["level"], string> = {
  critical: "bg-rose-600/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
  high: "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/30",
  low: "bg-muted text-muted-foreground border-border",
};

export default function NdrPage() {
  const { locale } = useI18n();
  const [hours, setHours] = useState(24);
  const [tab, setTab] = useState<"hosts" | "beacons" | "exfil" | "scans">("hosts");
  const [data, setData] = useState<Report | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [target, setTarget] = useState<RiskHost | null>(null);
  const [qHours, setQHours] = useState("4");
  const [qReason, setQReason] = useState("");
  const qApply = useApply("quarantine-apply");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const r = await fetch(`/intel/ndr?hours=${hours}&locale=${locale}`, { cache: "no-store" });
      const j = (await r.json()) as Report;
      if (!r.ok && !j.hosts) throw new Error(`HTTP ${r.status}`);
      setData(j);
      setError(j.available ? "" : "Banco de logs (ClickHouse) indisponível para análise NDR.");
    } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, [hours, locale]);
  useEffect(() => { load(); }, [load]);

  const isolate = async () => {
    if (!target) return;
    const ip = target.ip;
    const h = Number(qHours);
    const reason = qReason.trim() || `NDR score ${target.score}: ${target.reasons.join(", ")}`;
    setTarget(null);
    await qApply.apply(async () => {
      const r = await fetch("/intel/quarantine", { cache: "no-store" });
      const cur = ((await r.json()) as { settings: QCfg }).settings;
      const now = Math.floor(Date.now() / 1000);
      const next: QCfg = {
        ...cur,
        enabled: true,
        hosts: [
          ...cur.hosts.filter((x) => x.target !== ip),
          { target: ip, kind: "ip", reason: reason.slice(0, 200), added_at: now, expires_at: h > 0 ? now + h * 3600 : null, by: "ndr" },
        ],
      };
      await putJson("/intel/quarantine", next);
    });
    await load();
  };

  const when = (ms: number) => (ms ? new Date(ms).toLocaleString(locale, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—");
  const s = data?.summary;
  const riskCounts = useMemo(() => {
    const out = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const h of data?.hosts ?? []) out[h.level]++;
    return out;
  }, [data]);
  const exfilChart = useMemo(
    () => (data?.exfil ?? []).slice(0, 6).map((e) => ({
      host: e.src,
      recentMb: Number((e.recent_bytes / (1024 * 1024)).toFixed(1)),
      baseMb: Number((e.baseline_bytes / (1024 * 1024)).toFixed(1)),
    })),
    [data],
  );
  const gaugeTone = (lvl: RiskHost["level"]) => (lvl === "critical" ? "bad" : lvl === "high" ? "warn" : lvl === "medium" ? "info" : "ok");

  return (
    <div className="space-y-5">
      <PageHeader title="Comportamento (NDR)" subtitle="Detecção comportamental sobre os logs e fluxos do ClickHouse: C2 beaconing, picos de upload, varredura interna e score de risco por host.">
        <select className={`${fieldClass} !w-36`} value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Janela">
          <option value={6}>Últimas 6 h</option>
          <option value={24}>Últimas 24 h</option>
          <option value={72}>Últimos 3 dias</option>
        </select>
        <Button variant="outline" size="sm" onClick={load} disabled={loading}><RefreshCw className="mr-2 h-3.5 w-3.5" />Atualizar</Button>
      </PageHeader>
      <Alerts error={error} />
      {qApply.note}

      <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border lg:grid-cols-5">
        {([
          ["Hosts em risco", s?.hosts_at_risk ?? 0],
          ["Risco crítico", s?.critical ?? 0],
          ["Beaconing C2", s?.beacons ?? 0],
          ["Picos de upload", s?.exfil ?? 0],
          ["Varredura interna", s?.scans ?? 0],
        ] as const).map(([l, v]) => (
          <div key={l} className="bg-card p-4">
            <dt className="text-[13px] text-muted-foreground">{l}</dt>
            <dd className="mt-1 text-2xl font-semibold tabular-nums">{data ? v.toLocaleString(locale) : "—"}</dd>
          </div>
        ))}
      </dl>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="p-4">
          <h2 className="mb-3 text-[13px] font-semibold">Distribuição de hosts por risco</h2>
          <SeverityDonut
            size={122}
            centerValue={data ? (data.hosts.length).toLocaleString(locale) : "—"}
            centerLabel="hosts"
            data={[
              { name: "Crítico", value: riskCounts.critical, color: "#f43f5e" },
              { name: "Alto", value: riskCounts.high, color: "#f97316" },
              { name: "Médio", value: riskCounts.medium, color: "#f59e0b" },
              { name: "Baixo", value: riskCounts.low, color: "#10b981" },
            ]}
          />
        </Card>
        <Card className="p-4">
          <h2 className="mb-2 text-[13px] font-semibold">Upload anômalo vs. média histórica (7 dias)</h2>
          {exfilChart.length > 0 ? (
            <div className="h-[136px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={exfilChart} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
                  <CartesianGrid vertical={false} stroke="hsl(var(--border))" />
                  <XAxis dataKey="host" tick={{ fontSize: 10, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} />
                  <YAxis width={42} tick={{ fontSize: 10, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} unit="MB" />
                  <Tooltip contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12, color: "hsl(var(--popover-foreground))" }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="baseMb" name="Média 7d (MB)" fill="#64748b" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                  <Bar dataKey="recentMb" name="Janela atual (MB)" fill="#f97316" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-[136px] items-center justify-center rounded-lg border border-dashed border-border px-4 text-center text-xs text-muted-foreground">
              Nenhum desvio atípico de upload acima do baseline nesta janela.
            </div>
          )}
        </Card>
      </div>

      <div className="flex flex-wrap gap-2 border-b border-border pb-2">
        {([
          ["hosts", `Hosts em risco (${data?.hosts.length ?? 0})`],
          ["beacons", `Beaconing C2 (${data?.beacons.length ?? 0})`],
          ["exfil", `Picos de upload (${data?.exfil.length ?? 0})`],
          ["scans", `Varredura interna (${data?.scans.length ?? 0})`],
        ] as const).map(([k, l]) => (
          <Button key={k} size="sm" variant={tab === k ? "default" : "ghost"} onClick={() => setTab(k)}>{l}</Button>
        ))}
      </div>

      {tab === "hosts" && (
        <Card className="relative overflow-x-auto">
          <table className="w-full min-w-[780px] text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="px-4 py-2.5 font-medium">Score</th><th className="px-3 py-2.5 font-medium">Host</th>
              <th className="px-3 py-2.5 font-medium">Sinais detectados</th><th className="px-3 py-2.5 font-medium">Última atividade</th>
              <th className="px-4 py-2.5 text-right font-medium">Ação</th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {(data?.hosts ?? []).map((h) => {
                const isolated = data?.quarantined.includes(h.ip);
                return (
                  <tr key={h.ip} className="transition-colors hover:bg-muted/40">
                    <td className="px-4 py-2.5"><RadialGauge value={Math.min(100, h.score)} label={String(h.score)} tone={gaugeTone(h.level)} size={44} /></td>
                    <td className="px-3 py-3">
                      <Link href={`/logs?q=${encodeURIComponent(h.ip)}`} className="font-medium tabular-nums hover:underline">{h.ip}</Link>
                      {h.intel?.local?.hostname && <span className="block text-xs text-muted-foreground">{h.intel.local.hostname}{h.intel.local.vendor ? ` · ${h.intel.local.vendor}` : ""}</span>}
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1.5">
                        {h.reasons.length ? h.reasons.map((reason) => (
                          <span key={reason} className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${LVL[h.level]}`}>{reason}</span>
                        )) : <span className="text-xs text-muted-foreground">—</span>}
                      </div>
                    </td>
                    <td className="px-3 py-3 tabular-nums text-muted-foreground">{when(h.last)}</td>
                    <td className="px-4 py-3 text-right">
                      {isolated ? <Link href="/threats/quarantine" className="text-xs font-medium text-rose-700 underline dark:text-rose-300">Em quarentena</Link> :
                        <Button size="sm" variant="outline" disabled={qApply.busy} onClick={() => { setTarget(h); setQReason(`NDR score ${h.score}: ${h.reasons.join(", ")}`); setQHours("4"); }}>
                          <ShieldAlert className="mr-1.5 h-3.5 w-3.5" />Colocar em quarentena
                        </Button>}
                    </td>
                  </tr>
                );
              })}
              {!loading && !(data?.hosts.length) && <tr><td colSpan={5} className="px-4 py-10 text-center text-muted-foreground">Nenhum comportamento anômalo detectado nesta janela.</td></tr>}
            </tbody>
          </table>
        </Card>
      )}

      {tab === "beacons" && (
        <Card className="relative overflow-x-auto">
          <table className="w-full min-w-[780px] text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="px-4 py-2.5 font-medium">Origem</th><th className="px-3 py-2.5 font-medium">Destino</th>
              <th className="px-3 py-2.5 font-medium">Conexões</th><th className="px-3 py-2.5 font-medium">Intervalo médio</th>
              <th className="px-3 py-2.5 font-medium">Regularidade (CV)</th><th className="px-4 py-2.5 font-medium">Última</th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {(data?.beacons ?? []).map((b, i) => (
                <tr key={`${b.src}-${b.dst}-${b.dport}-${i}`}>
                  <td className="px-4 py-2.5 tabular-nums font-medium">{b.src}</td>
                  <td className="px-3 py-2.5 tabular-nums">{b.dst}:{b.dport}{b.dst_org && <span className="block text-xs text-muted-foreground">{b.dst_cc ? `${flag(b.dst_cc)} ` : ""}{b.dst_org}</span>}</td>
                  <td className="px-3 py-2.5 tabular-nums">{b.count}</td>
                  <td className="px-3 py-2.5 tabular-nums">{b.avg_sec}s</td>
                  <td className="px-3 py-2.5 tabular-nums">
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
                        <div className="h-full rounded-full bg-amber-500 transition-[width] duration-500 ease-out" style={{ width: `${Math.max(8, Math.min(100, Math.round((1 - b.cv) * 100)))}%` }} />
                      </div>
                      <span className="text-xs">{(b.cv * 100).toFixed(1)}%</span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5 tabular-nums text-muted-foreground">{when(b.last)}</td>
                </tr>
              ))}
              {!loading && !(data?.beacons.length) && <tr><td colSpan={6} className="px-4 py-10 text-center text-muted-foreground">Nenhum padrão periódico (beaconing) detectado.</td></tr>}
            </tbody>
          </table>
        </Card>
      )}

      {tab === "exfil" && (
        <Card className="relative overflow-x-auto">
          <table className="w-full min-w-[680px] text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="px-4 py-2.5 font-medium">Host</th><th className="px-3 py-2.5 font-medium">Enviado na janela</th>
              <th className="px-3 py-2.5 font-medium">Média histórica (7 d)</th><th className="px-3 py-2.5 font-medium">Desvio</th>
              <th className="px-4 py-2.5 font-medium">Fonte</th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {(data?.exfil ?? []).map((e) => (
                <tr key={e.src}>
                  <td className="px-4 py-2.5 tabular-nums font-medium">{e.src}</td>
                  <td className="px-3 py-2.5 tabular-nums">{fmtBytes(e.recent_bytes)}</td>
                  <td className="px-3 py-2.5 tabular-nums text-muted-foreground">{fmtBytes(e.baseline_bytes)}</td>
                  <td className="px-3 py-2.5 font-semibold tabular-nums text-orange-700 dark:text-orange-300">{e.ratio}×</td>
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">{e.source === "flows" ? "IPFIX (gk.flows)" : "Web (gk.events)"}</td>
                </tr>
              ))}
              {!loading && !(data?.exfil.length) && <tr><td colSpan={5} className="px-4 py-10 text-center text-muted-foreground">Nenhum pico atípico de upload detectado.</td></tr>}
            </tbody>
          </table>
        </Card>
      )}

      {tab === "scans" && (
        <Card className="relative overflow-x-auto">
          <table className="w-full min-w-[680px] text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="px-4 py-2.5 font-medium">Origem</th><th className="px-3 py-2.5 font-medium">Destinos internos</th>
              <th className="px-3 py-2.5 font-medium">Portas negadas</th><th className="px-3 py-2.5 font-medium">Eventos</th>
              <th className="px-4 py-2.5 font-medium">Última</th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {(data?.scans ?? []).map((x) => (
                <tr key={x.src}>
                  <td className="px-4 py-2.5 tabular-nums font-medium">{x.src}</td>
                  <td className="px-3 py-2.5 tabular-nums">{x.dst_count}</td>
                  <td className="px-3 py-2.5 tabular-nums">{x.denied_ports}</td>
                  <td className="px-3 py-2.5 tabular-nums">{x.total_events}</td>
                  <td className="px-4 py-2.5 tabular-nums text-muted-foreground">{when(x.last)}</td>
                </tr>
              ))}
              {!loading && !(data?.scans.length) && <tr><td colSpan={5} className="px-4 py-10 text-center text-muted-foreground">Nenhuma varredura interna ou movimento lateral detectado.</td></tr>}
            </tbody>
          </table>
        </Card>
      )}

      <Dialog open={!!target} onOpenChange={(o) => !o && setTarget(null)}>
        <DialogContent>
          <DialogHeader><DialogTitle>Colocar {target?.ip} em quarentena</DialogTitle></DialogHeader>
          <CardContent className="space-y-3 p-0 text-sm">
            <p className="text-muted-foreground">O host será isolado imediatamente na tabela <code>inet gk_quarantine</code> (cortando conexões ativas), mantendo acesso apenas aos destinos de remediação/EDR configurados.</p>
            <label className="grid gap-1"><span>Duração</span>
              <select className={fieldClass} value={qHours} onChange={(e) => setQHours(e.target.value)}>
                <option value="1">1 hora</option>
                <option value="4">4 horas</option>
                <option value="24">24 horas</option>
                <option value="0">Manual (até liberar)</option>
              </select>
            </label>
            <label className="grid gap-1"><span>Motivo</span><Input value={qReason} onChange={(e) => setQReason(e.target.value)} /></label>
          </CardContent>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTarget(null)}>Cancelar</Button>
            <Button variant="destructive" onClick={isolate} disabled={qApply.busy}>Isolar host</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
