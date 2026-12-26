"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { AlertOctagon, AlertTriangle, CheckCircle2, ChevronRight, Info, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { LivePipeline, PipelineNode, RadialGauge, SeverityDonut, SkeletonBlock } from "@/components/charts/SocCharts";
import { http } from "@/lib/http";
import { IpsFeed, ipsFeed } from "@/lib/engines";
import { Item, loadAttention } from "@/lib/attention";
import { Check, loadPosture } from "@/lib/posture";
import { Reg, Sys, bits, loadInterfaces } from "@/lib/interfaces";
import { useIntel } from "@/lib/intel";
import { useFirewall } from "@/lib/firewall";
import { useI18n } from "@/lib/i18n";

// Central de controle. Cada número vem de uma fonte real; fonte que não responde aparece como "—", nunca como zero.
type Metrics = { hostname: string; os: string; uptime_human: string; cpu_usage: number; memory_usage: number; disk_usage: number; disk_free_gb: number; active_connections: number };
type Point = { time: string; incoming: number; outgoing: number };
type Conn = { src_ip: string; dst_ip: string };
type ProxyRow = { client: string; url: string; method: string; denied: boolean };
type Feed = { id: number; name: string; enabled: boolean; entry_count: number; last_error: string | null };
type Rule = { enabled?: boolean; action?: string };
type Fix = { engine: { suricata: string; unbound: string; squid: string } | null };
type Data = {
  met: Metrics | null; series: Point[] | null; conns: { entries: Conn[]; returned_count: number; total_count: number } | null; ips: IpsFeed | null; feeds: Feed[] | null;
  rules: Rule[] | null; nat: Rule[] | null; vpn: unknown[] | null; av: { engine: { engine_reachable: boolean } } | null; fix: Fix | null;
  proxy: { available: boolean; rows: ProxyRow[] } | null; net: { sys: Sys; regs: Reg[] } | null;
};
type State = "ok" | "warn" | "bad" | "off";

const safe = async <T,>(p: Promise<T>): Promise<T | null> => { try { return await p; } catch { return null; } };
const json = <T,>(u: string) => fetch(u, { cache: "no-store" }).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json() as Promise<T>; });
const rate = (k: number) => (k >= 1024 ? `${(k / 1024).toFixed(1)} MB/s` : `${k.toFixed(0)} KB/s`);
const siteOf = (r: ProxyRow) => (r.method === "CONNECT" ? r.url.replace(/:\d+$/, "") : r.url.replace(/^[a-z]+:\/\//i, "").split(/[/:]/)[0]);
const top = (names: string[], n = 5) => { const m = new Map<string, number>(); names.forEach((x) => m.set(x, (m.get(x) ?? 0) + 1)); return Array.from(m.entries()).sort((a, b) => b[1] - a[1]).slice(0, n); };
const DOT: Record<State, string> = { ok: "bg-emerald-500", warn: "bg-amber-500", bad: "bg-rose-500", off: "bg-slate-400" };
const link = "text-[13px] text-blue-700 underline-offset-2 hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary dark:text-blue-300";

function Panel({ title, href, action, children, className = "" }: { title: string; href?: string; action?: string; children: React.ReactNode; className?: string }) {
  return (
    <section className={`min-w-0 rounded-xl border border-border/90 bg-card p-4 soc-card ${className}`}>
      <div className="mb-3 flex items-baseline justify-between gap-3"><h2 className="text-[15px] font-semibold">{title}</h2>{href && <Link href={href} className={link}>{action}</Link>}</div>
      {children}
    </section>
  );
}
function Figure({ value, label, href, tone }: { value: React.ReactNode; label: string; href: string; tone?: "bad" | "warn" }) {
  return (
    <Link href={href} className="block rounded px-1 py-1 hover:bg-muted/60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary">
      <span className={`block text-xl font-semibold leading-6 ${tone === "bad" ? "text-rose-600 dark:text-rose-400" : tone === "warn" ? "text-amber-700 dark:text-amber-400" : ""}`}>{value}</span>
      <span className="block text-xs text-muted-foreground">{label}</span>
    </Link>
  );
}
// barras horizontais de uma só série: o valor fica na ponta, o título diz o que é
function Bars({ rows, empty }: { rows: [string, number][] | null; empty: string }) {
  const { t, locale } = useI18n();
  if (!rows) return <p className="py-3 text-[13px] text-muted-foreground">{t("No answer from the source.")}</p>;
  if (!rows.length) return <p className="py-3 text-[13px] text-muted-foreground">{empty}</p>;
  const max = Math.max(...rows.map((r) => r[1]));
  return (
    <ul className="space-y-2">
      {rows.map(([name, n]) => (
        <li key={name} title={`${name}: ${n.toLocaleString(locale)}`} className="text-[13px]">
          <span className="flex justify-between gap-3"><span className="truncate">{name}</span><span className="tabular-nums text-muted-foreground">{n.toLocaleString(locale)}</span></span>
          <span className="mt-1 block h-1 rounded-r" style={{ width: `${Math.max(2, (n / max) * 100)}%`, background: "var(--serie-in)" }} />
        </li>
      ))}
    </ul>
  );
}

export default function ControlCenter() {
  const { t, locale } = useI18n();
  const { fw } = useFirewall(15_000);
  const [d, setD] = useState<Data | null>(null);
  const [checks, setChecks] = useState<Check[] | null>(null);
  const [items, setItems] = useState<Item[] | null>(null);
  const [at, setAt] = useState<Date | null>(null);
  const [rates, setRates] = useState<Record<string, { rx: number; tx: number }>>({});
  const prev = useRef<Record<string, { rx: number; tx: number; at: number }>>({});

  const load = useCallback(async () => {
    const [met, series, conns, ips, feeds, rules, nat, vpn, av, fix, proxy, net] = await Promise.all([
      safe(http<Metrics>("/system/metrics")), safe(http<Point[]>("/reports/traffic-stats")), safe(json<{ available: boolean; entries: Conn[]; returned_count: number; total_count: number }>("/intel/flows?limit=300")),
      safe(ipsFeed(1)), safe(http<Feed[]>("/ngfw/threat-feeds")), safe(http<Rule[]>("/rules")), safe(http<Rule[]>("/nat")),
      safe(json<{ wireguard?: { enabled?: boolean; peers?: { enabled?: boolean }[] }; openvpn?: { enabled?: boolean; users?: { enabled?: boolean }[] }; tailscale?: { enabled?: boolean } }>("/intel/vpn").then((v) => v ? [
        ...(v.wireguard?.enabled ? (v.wireguard.peers ?? []).filter((p) => p.enabled !== false) : []),
        ...(v.openvpn?.enabled ? (v.openvpn.users ?? []).filter((u) => u.enabled !== false) : []),
        ...(v.tailscale?.enabled ? [{ name: "tailscale" }] : []),
      ] : [])),
      safe(http<{ engine: { engine_reachable: boolean } }>("/antivirus/status")), safe(json<Fix>("/fix/status")), safe(json<{ available: boolean; rows: ProxyRow[] }>("/intel/proxy-log")), safe(loadInterfaces()),
    ]);
    if (net) {
      const now = Date.now(); const next: Record<string, { rx: number; tx: number }> = {};
      net.sys.interfaces.forEach((n) => { const p = prev.current[n.name]; if (p && now > p.at) next[n.name] = { rx: (Math.max(0, n.rx - p.rx) * 8000) / (now - p.at), tx: (Math.max(0, n.tx - p.tx) * 8000) / (now - p.at) }; prev.current[n.name] = { rx: n.rx, tx: n.tx, at: now }; });
      setRates(next);
    }
    setD({ met, series, conns: conns?.available ? conns : null, ips, feeds, rules, nat, vpn, av, fix, proxy: proxy?.available ? proxy : null, net }); setAt(new Date());
  }, []);
  const slow = useCallback(() => { loadPosture().then(setChecks); loadAttention(t, locale).then(setItems); }, [t, locale]);
  useEffect(() => { load(); const i = setInterval(load, 10_000); return () => clearInterval(i); }, [load]);
  useEffect(() => { slow(); const i = setInterval(slow, 60_000); return () => clearInterval(i); }, [slow]);

  const intel = useIntel(useMemo(() => (d?.conns?.entries ?? []).flatMap((c) => [c.src_ip, c.dst_ip]), [d]), { locale });
  const countries = useMemo(() => (d?.conns ? top(d.conns.entries.flatMap((c) => { const p = [intel[c.dst_ip], intel[c.src_ip]].find((i) => i?.scope === "public"); return p ? [p.country ?? t("Unknown")] : []; })) : null), [d, intel, t]);
  const sites = useMemo(() => (d?.proxy ? top(d.proxy.rows.filter((r) => !r.denied).map(siteOf)) : null), [d]);
  const denied = useMemo(() => (d?.proxy ? top(d.proxy.rows.filter((r) => r.denied).map(siteOf)) : null), [d]);

  const day = d?.ips?.day;
  const last = d?.series?.[d.series.length - 1];
  const m = d?.met;
  const done = checks?.filter((c) => c.ok !== null) ?? [];
  const good = done.filter((c) => c.ok).length;
  const pct = done.length ? Math.round((good / done.length) * 100) : 0;
  const unit = (s?: string): State => (!s ? "off" : s === "active" ? "ok" : "bad");
  const nics = d?.net?.sys.interfaces ?? [];
  const engines: [string, State, string][] = [
    [t("Firewall and routing"), !fw ? "off" : fw.applied ? "ok" : "warn", "/firewall/rules"],
    [t("Intrusion prevention"), unit(d?.fix?.engine?.suricata), "/ips"], [t("DNS / web filter"), unit(d?.fix?.engine?.unbound), "/web-filter"],
    [t("Web proxy"), !d?.fix?.engine ? "off" : d.fix.engine.squid === "active" ? "ok" : "warn", "/proxy"], [t("Antivirus"), !d?.av ? "off" : d.av.engine.engine_reachable ? "ok" : "bad", "/antivirus"],
  ];
  const word: Record<State, string> = { ok: t("Running"), warn: t("Stopped"), bad: t("Failure"), off: "—" };
  const meter = (label: string, v?: number) => (
    <Link href="/system/configuration" className="block rounded-md px-1 py-1 transition-colors hover:bg-muted/60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary">
      <span className="flex justify-between text-[13px]"><span className="text-muted-foreground">{label}</span><span className="font-medium tabular-nums">{v === undefined ? "—" : `${v.toFixed(0)}%`}</span></span>
      <span className="mt-1 block h-1.5 overflow-hidden rounded-full bg-blue-600/15 dark:bg-blue-400/20"><span className={`block h-full rounded-full transition-[width] duration-500 ease-out motion-reduce:transition-none ${(v ?? 0) >= 90 ? "bg-rose-500" : (v ?? 0) >= 75 ? "bg-amber-500" : "bg-blue-600 dark:bg-blue-500"}`} style={{ width: `${Math.min(100, v ?? 0)}%` }} /></span>
    </Link>
  );
  const feedTotal = (d?.feeds ?? []).filter((f) => f.enabled).reduce((a, f) => a + f.entry_count, 0);
  const pipeNodes: PipelineNode[] = [
    { id: "wan", label: "WAN / Borda", detail: last ? `${rate(last.incoming)} / ${rate(last.outgoing)}` : (d?.net ? `${nics.length} interfaces` : "—"), state: nics.some((n) => n.carrier) ? "ok" : d?.net ? "warn" : "off", href: "/traffic-monitor/flows" },
    { id: "fw", label: "Firewall & Listas", detail: d?.feeds ? `${feedTotal.toLocaleString(locale)} IPs` : "—", state: !fw ? "off" : fw.applied ? "ok" : "warn", href: "/firewall/rules" },
    { id: "ips", label: "Suricata IPS", detail: day ? `${(day.counts.critical + day.counts.high + day.counts.medium).toLocaleString(locale)} alertas (24h)` : word[unit(d?.fix?.engine?.suricata)], state: unit(d?.fix?.engine?.suricata), href: "/ips" },
    { id: "proxy", label: "Proxy / App-ID", detail: d?.proxy ? `${d.proxy.rows.length} req. recentes` : word[!d?.fix?.engine ? "off" : d.fix.engine.squid === "active" ? "ok" : "warn"], state: !d?.fix?.engine ? "off" : d.fix.engine.squid === "active" ? "ok" : "warn", href: "/traffic-monitor/apps" },
    { id: "lan", label: "LAN Interna", detail: d?.conns ? `${d.conns.total_count.toLocaleString(locale)} sessões` : "—", state: d?.conns ? "ok" : "off", href: "/firewall/states" },
  ];
  const icon = { critical: <AlertOctagon className="h-4 w-4 text-rose-600 dark:text-rose-400" aria-label={t("critical")} />, warning: <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400" aria-label={t("attention")} />, info: <Info className="h-4 w-4 text-sky-600 dark:text-sky-400" aria-label={t("information")} /> };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div><h1 className="text-2xl font-semibold tracking-tight">{t("Control center")}</h1><p className="mt-0.5 text-[13px] text-muted-foreground">{m ? `${m.hostname} · ${m.os} · ${t("Up for {time}", { time: m.uptime_human })}` : t("Loading system data")}</p></div>
        <div className="flex items-center gap-3">{at && <span className="text-xs text-muted-foreground">{t("Updated at {time}", { time: at.toLocaleTimeString(locale) })}</span>}<Button variant="outline" size="sm" onClick={() => { load(); slow(); }}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button></div>
      </div>

      <LivePipeline nodes={pipeNodes} title="Pipeline de inspeção ao vivo" />

      <div className="grid items-start gap-4 lg:grid-cols-2 xl:grid-cols-[minmax(0,3fr)_minmax(0,6fr)_minmax(0,3fr)]">
        <Panel title={t("System")} className="xl:h-full">
          <ul className="space-y-0.5">
            {engines.map(([name, s, href]) => <li key={name}><Link href={href} className="flex items-center gap-2 rounded px-1 py-1 text-[13px] hover:bg-muted/60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"><span className={`h-2 w-2 flex-none rounded-full ${DOT[s]}`} aria-hidden="true" /><span className="flex-1">{name}</span><span className="text-muted-foreground">{word[s]}</span></Link></li>)}
          </ul>
          <div className="mt-3 space-y-1.5 border-t border-border pt-3">{meter(t("CPU"), m?.cpu_usage)}{meter(t("Memory"), m?.memory_usage)}{meter(t("Disk"), m?.disk_usage)}</div>
          <div className="mt-3 grid grid-cols-2 gap-2 border-t border-border pt-3">
            <Figure href="/firewall/states" value={d?.conns ? d.conns.total_count.toLocaleString(locale) : "—"} label={t("Connections")} />
            <Figure href="/vpn" value={d?.vpn ? d.vpn.length : "—"} label={t("VPN tunnels registered")} />
            <Figure href="/traffic-monitor" value={last ? rate(last.incoming) : "—"} label={t("Inbound now")} />
            <Figure href="/traffic-monitor" value={last ? rate(last.outgoing) : "—"} label={t("Outbound now")} />
          </div>
        </Panel>

        <div className="min-w-0 space-y-4 lg:order-last lg:col-span-2 xl:order-none xl:col-span-1">
          <Panel title={t("Configuration health")} href="/health" action={t("View checks")}>
            {!checks ? (
              <div className="flex items-center gap-4"><SkeletonBlock className="h-[72px] w-[72px] rounded-full" /><div className="flex-1 space-y-2"><SkeletonBlock className="h-4 w-40" /><SkeletonBlock className="h-3 w-56" /></div></div>
            ) : (
              <div className="flex flex-wrap items-center gap-5 sm:flex-nowrap">
                <div className="flex items-center gap-4">
                  <RadialGauge value={pct} label={`${pct}%`} tone={pct >= 80 ? "ok" : pct >= 55 ? "warn" : "bad"} size={76} />
                  <div>
                    <p className="text-sm font-semibold tabular-nums">{good} / {done.length}</p>
                    <p className="text-xs text-muted-foreground">{t("{a} of {b} checks compliant", { a: good, b: done.length })}</p>
                  </div>
                </div>
                <dl className="grid flex-1 grid-cols-3 gap-2 text-center">
                  {(["high", "medium", "low"] as const).map((s) => { const all = done.filter((c) => c.severity === s); const bad = all.filter((c) => !c.ok).length; return <div key={s} className="rounded-lg bg-muted/60 px-2 py-2"><dd className={`text-xl font-semibold leading-6 tabular-nums ${bad ? s === "high" ? "text-rose-600 dark:text-rose-400" : s === "medium" ? "text-amber-700 dark:text-amber-400" : "" : "text-muted-foreground"}`}>{bad}<span className="text-sm font-normal text-muted-foreground">/{all.length}</span></dd><dt className="text-xs text-muted-foreground">{t(s === "high" ? "High" : s === "medium" ? "Medium" : "Low")}</dt></div>; })}
                </dl>
              </div>
            )}
          </Panel>
          <Panel title={t("Traffic")} href="/traffic-monitor" action={t("Open monitor")}>
            <div className="mb-1 flex gap-4 text-xs text-muted-foreground">
              <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded-full" style={{ background: "var(--serie-in)" }} />{t("Inbound")}</span><span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded-full" style={{ background: "var(--serie-out)" }} />{t("Outbound")}</span><span className="ml-auto">KB/s</span>
            </div>
            <div className="h-44">
              {d?.series?.length ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={d.series} margin={{ left: 0, right: 4, top: 6, bottom: 0 }}>
                    <defs>
                      <linearGradient id="cc-in" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.32} />
                        <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="cc-out" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#0d9488" stopOpacity={0.28} />
                        <stop offset="100%" stopColor="#0d9488" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid vertical={false} stroke="hsl(var(--border))" />
                    <XAxis dataKey="time" tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} tickLine={false} axisLine={false} minTickGap={70} />
                    <YAxis width={40} tickFormatter={(v: number) => (v >= 10_000 ? `${Math.round(v / 1000)}k` : v.toLocaleString(locale))} tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} tickLine={false} axisLine={false} allowDecimals={false} />
                    <Tooltip contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12, color: "hsl(var(--popover-foreground))" }} itemStyle={{ color: "hsl(var(--popover-foreground))" }} formatter={(v: number, n: string) => [rate(v), n]} />
                    <Area isAnimationActive={false} type="monotone" dataKey="incoming" name={t("Inbound")} stroke="var(--serie-in)" strokeWidth={2} fill="url(#cc-in)" />
                    <Area isAnimationActive={false} type="monotone" dataKey="outgoing" name={t("Outbound")} stroke="var(--serie-out)" strokeWidth={2} fill="url(#cc-out)" />
                  </AreaChart>
                </ResponsiveContainer>
              ) : d ? <p className="flex h-full items-center justify-center text-[13px] text-muted-foreground">{t("The backend has not collected traffic samples yet.")}</p> : <SkeletonBlock className="h-full w-full" />}
            </div>
            <div className="mt-4 grid gap-x-8 gap-y-5 border-t border-border pt-4 md:grid-cols-3">
              <div><h3 className="mb-2 text-[13px] font-medium">{t("Internet connections by country")}</h3><Bars rows={d ? countries : []} empty={t("No connection with the internet in the sample.")} /></div>
              <div><h3 className="mb-2 text-[13px] font-medium">{t("Most accessed sites through the proxy")}</h3><Bars rows={d ? sites : []} empty={t("No request through the proxy yet.")} /></div>
              <div><h3 className="mb-2 text-[13px] font-medium">{t("Sites blocked by the proxy")}</h3><Bars rows={d ? denied : []} empty={t("Nothing blocked recently.")} /></div>
            </div>
          </Panel>
        </div>

        <Panel title={t("Threats")} href="/threats" action={t("View details")} className="xl:h-full">
          <p className="mb-2 text-[13px] font-medium">{t("IPS alerts in 24 hours")}</p>
          {day ? (
            <SeverityDonut
              size={104}
              centerValue={(day.counts.critical + day.counts.high + day.counts.medium).toLocaleString(locale)}
              centerLabel="24h"
              data={[
                { name: t("Critical"), value: day.counts.critical, color: "#f43f5e" },
                { name: t("High"), value: day.counts.high, color: "#f59e0b" },
                { name: t("Medium"), value: day.counts.medium, color: "#10b981" },
              ]}
            />
          ) : (
            <div className="mt-1 grid grid-cols-3 gap-2">
              {([["critical", "Critical"], ["high", "High"], ["medium", "Medium"]] as const).map(([k, l]) => <Figure key={k} href="/ips/logs" value="—" label={t(l)} />)}
            </div>
          )}
          {!!day?.groups.length && (
            <ul className="mt-2 space-y-1.5" aria-label={t("Most frequent signatures")}>
              {day.groups.slice(0, 4).map((g, i) => <li key={`${g.alert.signature_id}-${g.alert.timestamp}-${i}`} className="flex items-baseline gap-3 text-[13px]"><Link href="/ips/logs" title={g.alert.threat_name} className="line-clamp-2 min-w-0 flex-1 underline-offset-2 hover:underline">{g.alert.threat_name}</Link><span className="tabular-nums text-muted-foreground">{g.n.toLocaleString(locale)}</span></li>)}
            </ul>
          )}
          <h3 className="mb-1 mt-4 border-t border-border pt-3 text-[13px] font-medium">{t("Reputation lists")}</h3>
          <table className="w-full text-[13px]"><thead className="sr-only"><tr><th>{t("Name")}</th><th>{t("Status")}</th><th>{t("Addresses")}</th></tr></thead><tbody>
            {(d?.feeds ?? []).map((f) => { const s: State = !f.enabled ? "off" : f.last_error || !f.entry_count ? "bad" : "ok"; return <tr key={f.id}><td className="py-1 pr-2">{f.name}</td><td className="py-1 pr-2 text-muted-foreground"><span className="flex items-center gap-1.5"><span className={`h-2 w-2 flex-none rounded-full ${DOT[s]}`} aria-hidden="true" />{s === "ok" ? t("Synchronized") : s === "off" ? t("Off") : t("Failure")}</span></td><td className="py-1 text-right tabular-nums">{f.entry_count.toLocaleString(locale)}</td></tr>; })}
          </tbody></table>
          {d && !d.feeds?.length && <p className="text-[13px] text-muted-foreground">{t("No list registered.")}</p>}
          {fw && !fw.applied && <p className="mt-2 text-xs text-muted-foreground">{t("The lists only block after the firewall ruleset is applied to the gateway.")}</p>}
        </Panel>
      </div>

      <div className="grid items-start gap-4 lg:grid-cols-2 xl:grid-cols-[minmax(0,5fr)_minmax(0,3fr)_minmax(0,4fr)]">
        <Panel title={t("Interfaces")} href="/network/interfaces" action={t("Configure")} className="relative overflow-x-auto xl:h-full">
          <table className="w-full min-w-[440px] text-[13px]"><thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="py-1.5 pr-3 font-medium">{t("Name")}</th><th className="py-1.5 pr-3 font-medium">{t("Zone")}</th><th className="py-1.5 pr-3 font-medium">{t("IP address")}</th><th className="py-1.5 text-right font-medium">{t("Traffic now")}</th></tr></thead>
            <tbody className="divide-y divide-border">{nics.map((n) => { const r = d?.net?.regs.find((x) => x.name === n.name); return (
              <tr key={n.name}><td className="py-2 pr-3"><Link href={`/network/interfaces/${encodeURIComponent(n.name)}`} className="flex items-center gap-2 font-medium underline-offset-2 hover:underline"><span className={`h-2 w-2 flex-none rounded-full ${n.carrier ? DOT.ok : DOT.off}`} role="img" aria-label={n.carrier ? t("Connected") : t("Disconnected")} />{r?.alias || n.name}</Link></td><td className="py-2 pr-3">{r?.role ?? "—"}</td><td className="py-2 pr-3 tabular-nums">{n.ipv4[0] ?? t("no address")}</td><td className="whitespace-nowrap py-2 text-right tabular-nums">{rates[n.name] ? `↓ ${bits(rates[n.name].rx)}  ↑ ${bits(rates[n.name].tx)}` : "…"}</td></tr>); })}</tbody></table>
        </Panel>
        <Panel title={t("Policies")} href="/firewall/rules" action={t("Manage")} className="xl:h-full">
          <div className="grid grid-cols-2 gap-2">
            <Figure href="/firewall/rules" value={d?.rules ? d.rules.filter((r) => r.enabled !== false).length : "—"} label={t("Active firewall rules")} />
            <Figure href="/firewall/rules" value={d?.rules ? d.rules.filter((r) => r.enabled === false).length : "—"} label={t("Disabled rules")} />
            <Figure href="/firewall/nat" value={d?.nat ? d.nat.length : "—"} label={t("NAT rules")} />
            <Figure href="/threats" value={d?.feeds ? d.feeds.filter((f) => f.enabled).length : "—"} label={t("Active reputation lists")} />
          </div>
        </Panel>
        <Panel title={t("Messages")} href="/alerts" action={t("View all")} className="lg:col-span-2 xl:col-span-1 xl:h-full">
          {!items ? <div className="space-y-2"><SkeletonBlock className="h-10" /><SkeletonBlock className="h-10" /><SkeletonBlock className="h-10" /></div> : items.length === 0 ? <p className="flex items-center gap-2 text-[13px]"><CheckCircle2 className="h-4 w-4 text-emerald-600" aria-hidden="true" />{t("Nothing needs attention right now.")}</p> : (
            <ul className="divide-y divide-border">{items.slice(0, 5).map((i, n) => <li key={n}><Link href={i.href} className="flex items-start gap-2.5 py-2 text-[13px] hover:bg-muted/60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"><span className="mt-0.5 flex-none">{icon[i.level]}</span><span className="min-w-0 flex-1"><span className="block truncate font-medium">{i.title}</span><span className="block truncate text-muted-foreground">{i.detail}</span></span><ChevronRight className="mt-0.5 h-4 w-4 flex-none text-muted-foreground" aria-hidden="true" /></Link></li>)}</ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
