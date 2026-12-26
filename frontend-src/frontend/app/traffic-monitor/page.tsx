"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, RefreshCw, Search } from "lucide-react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { Stat } from "@/components/IpsGroup";
import { http } from "@/lib/http";
import { errText, kb } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";
import { flag, useIntel } from "@/lib/intel";
import { IntelTag } from "@/components/IpIntel";
import DetailDialog from "@/components/DetailDialog";

// Monitor de tráfego com dados reais: vazão da placa (amostras de 5 s do backend), tabela de conexões (conntrack,
// lida pela cópia do root), aplicações por porta e hosts com mais sessões.
type Sample = { time: string; incoming: number; outgoing: number; connections: number; cpu: number; memory: number };
type Conn = { family: string; protocol: string; state: string | null; timeout: number | null; src_ip: string; src_port: number | null; dst_ip: string; dst_port: number | null; packets: number; bytes: number; geoip: { country?: string; country_code?: string } | null };
type Top = { name: string; n: number; bytes: number };
type States = { available: boolean; total_count: number; matching: number; returned_count: number; entries: Conn[]; note: string | null; apps: Top[]; hosts: Top[] };

const rate = (k: number) => (k >= 1024 ? `${(k / 1024).toFixed(2)} MB/s` : `${k.toFixed(1)} KB/s`);
const ep = (ip: string, port: number | null) => (port != null ? (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`) : ip);

export default function TrafficMonitorPage() {
  const { t, locale } = useI18n();
  const [series, setSeries] = useState<Sample[]>([]);
  const [st, setSt] = useState<States | null>(null);
  const [apps, setApps] = useState<Top[]>([]);
  const [hosts, setHosts] = useState<Top[]>([]);
  const [error, setError] = useState("");
  const [live, setLive] = useState(true);
  const [routing, setRouting] = useState<boolean | null>(null);
  useEffect(() => { fetch("/intel/interfaces", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then((d) => setRouting(d?.routing ?? null)).catch(() => {}); }, []);
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [proto, setProto] = useState("");
  const [detail, setDetail] = useState<Conn | null>(null);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  const load = useCallback(async () => {
    try {
      const qs = new URLSearchParams({ limit: "300" });
      if (query) qs.set("search", query);
      if (proto) qs.set("proto", proto);
      const [s, c] = await Promise.all([
        http<Sample[]>("/reports/traffic-stats"), fetch(`/intel/flows?${qs}`, { cache: "no-store" }).then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json() as Promise<States>; }),
      ]);
      setSeries(s); setSt(c); setApps(c.apps); setHosts(c.hosts); setError("");
    } catch (e) { setError(errText(e)); }
  }, [query, proto]);
  useEffect(() => {
    load();
    if (timer.current) clearInterval(timer.current);
    if (live) timer.current = setInterval(load, 5000);
    return () => { if (timer.current) clearInterval(timer.current); };
  }, [load, live]);

  const last = series[series.length - 1];
  const peakIn = useMemo(() => Math.max(0, ...series.map((s) => s.incoming)), [series]);
  const maxApp = Math.max(1, ...apps.map((a) => a.n));
  const maxHost = Math.max(1, ...hosts.map((h) => h.n));
  const ips = useMemo(() => (st?.entries ?? []).flatMap((c) => [c.src_ip, c.dst_ip]).concat((st?.hosts ?? []).map((h) => h.name)), [st]);
  const only = (ip: string) => { setQ(ip); setQuery(ip); setDetail(null); };
  const intel = useIntel(ips, { locale });
  // conexões com a internet agrupadas por país (pelo lado público da conexão)
  const countries = useMemo(() => {
    const m = new Map<string, { cc: string; name: string; n: number; orgs: Map<string, number> }>();
    for (const c of st?.entries ?? []) {
      const pub = [intel[c.dst_ip], intel[c.src_ip]].find((i) => i?.scope === "public");
      if (!pub) continue;
      const cc = pub.cc ?? "??";
      const e = m.get(cc) ?? { cc, name: pub.country ?? t("Unknown"), n: 0, orgs: new Map() };
      e.n++; if (pub.org) e.orgs.set(pub.org, (e.orgs.get(pub.org) ?? 0) + 1); m.set(cc, e);
    }
    return Array.from(m.values()).sort((a, b) => b.n - a.n);
  }, [st, intel, t]);
  const external = countries.reduce((a, c) => a + c.n, 0);

  return (
    <div className="space-y-6">
      <PageHeader title={t("Traffic Monitor")} subtitle={t("Live traffic on this gateway: throughput, open connections, applications and hosts.")}>
        {live && (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300">
            <span className="gk-live-dot h-1.5 w-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
            Ao vivo
          </span>
        )}
        <Button variant="outline" size="sm" onClick={() => setLive(!live)} aria-pressed={live}>{live ? <Pause className="mr-2 h-3.5 w-3.5" /> : <Play className="mr-2 h-3.5 w-3.5" />}{live ? t("Pause") : t("Resume")}</Button>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} test={routing === false ? t("This gateway does not route between its networks yet (packet forwarding is off), so the numbers are this server's own traffic.") : undefined} />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label={t("Incoming")} value={last ? rate(last.incoming) : "—"} tone="ok" hint={t("peak {v} in the last 3 min", { v: rate(peakIn) })} />
        <Stat label={t("Outgoing")} value={last ? rate(last.outgoing) : "—"} tone="ok" />
        <Stat label={t("Open connections")} value={st ? String(st.total_count) : "—"} tone="ok" hint={st && !st.available ? t("table not available") : undefined} />
        <Stat label={t("CPU / memory")} value={last ? `${last.cpu.toFixed(0)}% / ${last.memory.toFixed(0)}%` : "—"} tone={last && (last.cpu > 85 || last.memory > 90) ? "warn" : "ok"} />
      </div>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Throughput")}</CardTitle><p className="text-sm text-muted-foreground">{t("Samples every 5 seconds, last 3 minutes.")}</p></CardHeader>
        <CardContent className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={series} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
              <defs>
                <linearGradient id="tm-in" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.32} />
                  <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="tm-out" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#0d9488" stopOpacity={0.28} />
                  <stop offset="100%" stopColor="#0d9488" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
              <XAxis dataKey="time" tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} interval="preserveStartEnd" minTickGap={40} />
              <YAxis tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} width={56} tickFormatter={(v: number) => (v >= 1024 ? `${(v / 1024).toFixed(1)}M` : `${v.toFixed(0)}K`)} />
              <Tooltip formatter={(v: number, n: string) => [rate(v), n === "incoming" ? t("Incoming") : t("Outgoing")]} contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12, color: "hsl(var(--popover-foreground))" }} itemStyle={{ color: "hsl(var(--popover-foreground))" }} />
              <Area type="monotone" dataKey="incoming" stroke="var(--serie-in)" fill="url(#tm-in)" strokeWidth={2} isAnimationActive={false} />
              <Area type="monotone" dataKey="outgoing" stroke="var(--serie-out)" fill="url(#tm-out)" strokeWidth={2} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </CardContent>
        <CardContent className="flex gap-5 pt-0 text-xs text-muted-foreground"><span className="flex items-center gap-1.5"><span className="h-2 w-4 rounded-sm bg-[#2563eb]" />{t("Incoming")}</span><span className="flex items-center gap-1.5"><span className="h-2 w-4 rounded-sm bg-[#0d9488]" />{t("Outgoing")}</span></CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Applications")}</CardTitle><p className="text-sm text-muted-foreground">{t("Open connections grouped by service port.")}</p></CardHeader>
          <CardContent className="space-y-2.5">
            {apps.length === 0 && <p className="text-sm text-muted-foreground">{t("No active connections.")}</p>}
            {apps.map((a) => (
              <div key={a.name}>
                <div className="flex justify-between text-sm"><span>{a.name}</span><span className="tabular-nums text-muted-foreground">{a.n}</span></div>
                <div className="mt-1 h-1.5 rounded-full bg-muted"><div className="h-1.5 rounded-full bg-primary" style={{ width: `${(a.n / maxApp) * 100}%` }} /></div>
              </div>
            ))}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Top hosts")}</CardTitle><p className="text-sm text-muted-foreground">{t("Source addresses with the most open connections.")}</p></CardHeader>
          <CardContent className="space-y-2.5">
            {hosts.length === 0 && <p className="text-sm text-muted-foreground">{t("No active connections.")}</p>}
            {hosts.map((h) => (
              <button key={h.name} type="button" className="block w-full rounded text-left hover:bg-muted/50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary" onClick={() => only(h.name)} title={t("Show the connections of this host")}>
                <div className="flex justify-between gap-3 text-sm"><span className="truncate">{h.name}{intel[h.name]?.local?.hostname && <span className="ml-1.5 text-xs text-muted-foreground">{intel[h.name].local?.hostname?.split(".")[0]}</span>}</span><span className="tabular-nums text-muted-foreground">{h.n}</span></div>
                <div className="mt-1 h-1.5 rounded-full bg-muted"><div className="h-1.5 rounded-full bg-teal-600" style={{ width: `${(h.n / maxHost) * 100}%` }} /></div>
              </button>
            ))}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Internet connections by country")}</CardTitle><p className="text-sm text-muted-foreground">{t("{n} of the listed connections go to or come from the internet. Located with the offline GeoIP database: no address leaves the gateway.", { n: external })}</p></CardHeader>
        <CardContent>
          {countries.length === 0 ? <p className="text-sm text-muted-foreground">{t("No internet connections in the list.")}</p> : (
            <div className="grid gap-x-8 gap-y-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {countries.slice(0, 12).map((c) => (
                <div key={c.cc}>
                  <div className="flex justify-between gap-3 text-sm"><span className="truncate"><span aria-hidden="true">{flag(c.cc)}</span> {c.name}</span><span className="tabular-nums text-muted-foreground">{c.n}</span></div>
                  <div className="mt-1 h-1.5 rounded-full bg-muted"><div className="h-1.5 rounded-full bg-primary" style={{ width: `${(c.n / countries[0].n) * 100}%` }} /></div>
                  <p className="mt-0.5 truncate text-xs text-muted-foreground">{Array.from(c.orgs.entries()).sort((a, b) => b[1] - a[1]).slice(0, 2).map(([o]) => o).join(" · ")}</p>
                </div>
              ))}
            </div>
          )}
          <p className="mt-4 text-xs text-muted-foreground"><a href="https://db-ip.com" target="_blank" rel="noopener noreferrer" className="underline-offset-4 hover:underline">IP Geolocation by DB-IP</a></p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-end justify-between gap-3 pb-3">
          <div><CardTitle className="text-base">{t("Connections")}</CardTitle><p className="text-sm text-muted-foreground">{st ? t("Showing {a} of {b}. Click a row for details.", { a: st.returned_count, b: st.matching }) : t("Loading…")}</p></div>
          <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); setQuery(q.trim()); }}>
            <Input className="w-56 text-base sm:text-sm" placeholder={t("IP or port")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Filter by IP or port")} />
            <select className={`${fieldClass} h-10 !w-auto`} value={proto} onChange={(e) => setProto(e.target.value)} aria-label={t("Protocol")}>
              <option value="">{t("All protocols")}</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option>
            </select>
            <Button type="submit" variant="outline"><Search className="mr-2 h-4 w-4" />{t("Filter")}</Button>
            {query && <Button type="button" variant="ghost" onClick={() => { setQ(""); setQuery(""); }}>{t("Clear")}</Button>}
          </form>
        </CardHeader>
        <CardContent className="p-0">
          {st?.note && <p className="mx-6 mb-3 text-sm text-amber-700 dark:text-amber-400">{st.note}</p>}
          <div className="max-h-[520px] overflow-auto">
            <table className="w-full min-w-[760px] text-sm">
              <thead className="sticky top-0 bg-card"><tr className="border-y border-border text-left text-xs text-muted-foreground">
                <th className="px-4 py-2.5 font-medium">{t("Protocol")}</th><th className="px-3 py-2.5 font-medium">{t("Source")}</th><th className="px-3 py-2.5 font-medium">{t("Destination")}</th>
                <th className="px-3 py-2.5 font-medium">{t("State")}</th><th className="px-3 py-2.5 text-right font-medium">{t("Packets")}</th><th className="px-4 py-2.5 text-right font-medium">{t("Bytes")}</th>
              </tr></thead>
              <tbody className="divide-y divide-border">
                {st?.entries.map((c, i) => (
                  <tr key={i} tabIndex={0} role="button" onClick={() => setDetail(c)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setDetail(c))} className="cursor-pointer hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none">
                    <td className="px-4 py-2">{c.protocol}</td>
                    <td className="px-3 py-2"><span className="font-mono text-xs">{ep(c.src_ip, c.src_port)}</span><IntelTag intel={intel[c.src_ip]} org={false} /></td>
                    <td className="px-3 py-2"><span className="font-mono text-xs">{ep(c.dst_ip, c.dst_port)}</span><IntelTag intel={intel[c.dst_ip]} /></td>
                    <td className="px-3 py-2 text-xs">{c.state ?? "—"}</td>
                    <td className="px-3 py-2 text-right tabular-nums">{c.packets}</td>
                    <td className="px-4 py-2 text-right tabular-nums">{kb(c.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {st && st.entries.length === 0 && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{t("No connections match the filter.")}</p>}
          </div>
        </CardContent>
      </Card>

      {detail && (
        <DetailDialog onClose={() => setDetail(null)} title={`${t("Connection")} ${detail.protocol}`}
          facts={[["State", detail.state ?? "—"], ["Expires in", detail.timeout != null ? `${detail.timeout} s` : "—"], ["Packets", String(detail.packets)], ["Bytes", kb(detail.bytes)]]}
          source={{ ip: detail.src_ip, port: detail.src_port, action: <Button size="sm" variant="outline" onClick={() => only(detail.src_ip)}>{t("Only this address")}</Button> }}
          destination={{ ip: detail.dst_ip, port: detail.dst_port, action: <Button size="sm" variant="outline" onClick={() => only(detail.dst_ip)}>{t("Only this address")}</Button> }} />
      )}
    </div>
  );
}
