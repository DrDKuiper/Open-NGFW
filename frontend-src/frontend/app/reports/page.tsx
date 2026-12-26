"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ChevronDown, ChevronUp, Download, Printer } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { SeverityDonut, SkeletonBlock } from "@/components/charts/SocCharts";
import { flag, useIntel } from "@/lib/intel";
import { Rule, loadRules } from "@/lib/policy";
import { SERVICES } from "@/lib/services";
import { size } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

type Pair = [string, number];
type Rep = {
  first: string | null; days: { day: string; allowed: number; denied: number; web: number; bytes: number }[]; hours: { hour: number; allowed: number; denied: number; web: number; bytes: number }[];
  totals: { hosts: number; sites: number; allowed: number; denied: number; web: number; bytes: number; blocked: number; virus: number };
  hosts: { ip: string; c: number; d: number; w: number; b: number; x: number }[]; sites: Pair[]; blocked: Pair[]; dst: Pair[]; ports: Pair[]; rules: Pair[]; threats: Pair[]; ips: { sid: string; name: string; sev: number; n: number }[]; virus: [number, string, string, string][]; auth: { ok: number; fail: number };
};
const KINDS = [["summary", "Executive summary"], ["web", "Web use"], ["traffic", "Traffic"], ["security", "Security"]] as const;
type Kind = (typeof KINDS)[number][0];
// os dias dos relatórios seguem o horário de Brasília
const today = (back = 0) => new Intl.DateTimeFormat("en-CA", { timeZone: "America/Sao_Paulo" }).format(new Date(Date.now() - back * 86400_000));
const RANGES: [string, string, () => [string, string]][] = [["today", "Today", () => [today(), today()]], ["yesterday", "Yesterday", () => [today(1), today(1)]], ["7", "Last 7 days", () => [today(6), today()]], ["30", "Last 30 days", () => [today(29), today()]], ["custom", "Other period", () => [today(6), today()]]];
type Table = { id: string; title: string; head: string[]; rows: (string | number)[][]; num?: number[] };

export default function ReportsPage() {
  const { t, locale } = useI18n();
  const [kind, setKind] = useState<Kind>("summary");
  const [range, setRange] = useState("today");
  const [span, setSpan] = useState<[string, string]>([today(), today()]);
  const [r, setR] = useState<Rep | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const load = useCallback(async () => {
    try {
      const x = await fetch(`/intel/reports?from=${span[0]}&to=${span[1]}`, { cache: "no-store" });
      const d = await x.json();
      if (!x.ok) throw new Error(t(d.error));
      setR(d);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [span, t]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { loadRules().then(setRules).catch(() => {}); }, []);

  const intel = useIntel(useMemo(() => (r ? [...r.hosts.slice(0, 100).map((h) => h.ip), ...r.dst.map((d) => d[0]), ...r.virus.slice(0, 50).map((v) => v[1])] : []), [r]), { locale });
  const n = (x: number) => x.toLocaleString(locale);
  const host = (ip: string) => { const h = intel[ip]?.local?.hostname?.split(".")[0]; return h ? `${h} (${ip})` : ip; };
  const port = (k: string) => { const [p, d] = k.split("/"); const s = d && SERVICES.find((x) => x.proto === p && x.ports.split(",").some((y) => { const [a, b = a] = y.split("-").map(Number); return b - a < 100 && Number(d) >= a && Number(d) <= b; })); return s ? `${s.name} (${k})` : k; };
  const rule = (k: string) => { const [id, v] = k.split("|"); const x = rules.find((y) => y.id === id); return `${id === "default" ? t("Default policy") : id === "vpn" ? "VPN" : id === "dnat" ? "DNAT" : x ? x.name : `#${id}`} · ${v === "D" ? t("Denied") : t("Allowed")}`; };
  const threat = (k: string) => (k === "virus" ? t("Virus blocked in the proxy") : k === "dos" ? t("DoS limit") : k === "geo" ? t("Blocked country") : k === "crowdsec" ? "CrowdSec" : t("List: {n}", { n: k.replace(/^threat_/, "").replace(/_/g, " ") }));

  const countries = useMemo(() => { const m = new Map<string, number>(); for (const [ip, c] of r?.dst ?? []) { const i = intel[ip]; const k = i?.cc ? `${flag(i.cc)} ${i.country}` : t("Unknown"); m.set(k, (m.get(k) ?? 0) + c); } return Array.from(m.entries()).sort((a, b) => b[1] - a[1]); }, [r, intel, t]);
  const orgs = useMemo(() => { const m = new Map<string, number>(); for (const [ip, c] of r?.dst ?? []) { const k = intel[ip]?.org ?? t("Unknown"); m.set(k, (m.get(k) ?? 0) + c); } return Array.from(m.entries()).sort((a, b) => b[1] - a[1]); }, [r, intel, t]);
  const SEV = ["", "Critical", "High", "Medium"];
  const all: Record<string, Table> = !r ? {} : {
    hosts: { id: "hosts", title: "Most active machines", head: ["Machine", "Connections", "Sites opened", "Data in the proxy", "Blocks"], rows: r.hosts.filter((h) => h.c + h.w + h.b > 0).map((h) => [host(h.ip), n(h.c), n(h.w), size(h.b), n(h.x)]), num: [1, 2, 3, 4] },
    sites: { id: "sites", title: "Most visited sites", head: ["Site", "Visits"], rows: r.sites.map(([a, b]) => [a, n(b)]), num: [1] },
    blocked: { id: "blocked", title: "Blocked sites", head: ["Site", "Attempts"], rows: r.blocked.map(([a, b]) => [a, n(b)]), num: [1] },
    countries: { id: "countries", title: "Destination countries", head: ["Country", "Connections"], rows: countries.map(([a, b]) => [a, n(b)]), num: [1] },
    orgs: { id: "orgs", title: "Destination companies", head: ["Company", "Connections"], rows: orgs.map(([a, b]) => [a, n(b)]), num: [1] },
    ports: { id: "ports", title: "Services used", head: ["Service", "Connections"], rows: r.ports.map(([a, b]) => [port(a), n(b)]), num: [1] },
    rules: { id: "rules", title: "Connections by rule", head: ["Rule", "Connections"], rows: r.rules.map(([a, b]) => [rule(a), n(b)]), num: [1] },
    denied: { id: "denied", title: "Machines most denied by the firewall", head: ["Machine", "Denied"], rows: [...r.hosts].filter((h) => h.d).sort((a, b) => b.d - a.d).map((h) => [host(h.ip), n(h.d)]), num: [1] },
    threats: { id: "threats", title: "Threats blocked", head: ["Protection", "Blocks"], rows: r.threats.map(([a, b]) => [threat(a), n(b)]), num: [1] },
    ips: { id: "ips", title: "IPS alerts", head: ["Severity", "Signature", "SID", "Alerts"], rows: r.ips.map((x) => [t(SEV[x.sev] ?? "Low"), x.name, x.sid, n(x.n)]), num: [3] },
    virus: { id: "virus", title: "Viruses found", head: ["Time", "Machine", "Address", "Threat"], rows: r.virus.map(([a, b, c, d]) => [new Date(a * 1000).toLocaleString(locale), host(b), c, d]) },
  };
  const show: Record<Kind, string[]> = { summary: ["hosts", "sites", "threats", "blocked"], web: ["sites", "hosts", "blocked", "virus"], traffic: ["hosts", "ports", "countries", "orgs", "rules", "denied"], security: ["threats", "ips", "virus", "denied", "blocked"] };
  const csv = (x: Table) => { const esc = (v: string | number) => { const s = String(v); return `"${(/^[=+\-@\t]/.test(s) ? "'" : "") + s.replace(/"/g, '""')}"`; }; const url = URL.createObjectURL(new Blob(["\ufeff" + [x.head.map((h) => t(h)), ...x.rows].map((l) => l.map(esc).join(";")).join("\r\n")], { type: "text/csv;charset=utf-8" })); const a = document.createElement("a"); a.href = url; a.download = `${x.id}-${span[0]}-${span[1]}.csv`; a.click(); URL.revokeObjectURL(url); };
  const single = span[0] === span[1];
  const chart = !r ? [] : single ? r.hours.map((h) => ({ x: `${String(h.hour).padStart(2, "0")}h`, a: kind === "web" ? h.web : h.allowed, b: h.denied })) : r.days.map((d) => ({ x: d.day.slice(8) + "/" + d.day.slice(5, 7), a: kind === "web" ? d.web : d.allowed, b: d.denied }));
  const day = (s: string) => s.split("-").reverse().join("/");

  const donutInfo = useMemo(() => {
    if (!r) return null;
    if (kind === "security") {
      const counts = { crit: 0, high: 0, med: 0, low: 0 };
      for (const x of r.ips) {
        if (x.sev === 1) counts.crit += x.n;
        else if (x.sev === 2) counts.high += x.n;
        else if (x.sev === 3) counts.med += x.n;
        else counts.low += x.n;
      }
      const total = counts.crit + counts.high + counts.med + counts.low;
      if (total > 0) {
        return {
          title: "Alertas IPS por severidade",
          center: n(total),
          label: "alertas",
          data: [
            { name: t("Critical"), value: counts.crit, color: "#f43f5e" },
            { name: t("High"), value: counts.high, color: "#f59e0b" },
            { name: t("Medium"), value: counts.med, color: "#3b82f6" },
            { name: t("Low"), value: counts.low, color: "#10b981" },
          ],
        };
      }
    }
    if (kind === "web") {
      const ok = Math.max(0, r.totals.web - r.totals.blocked);
      return {
        title: "Resumo de acesso web",
        center: n(r.totals.web + r.totals.blocked),
        label: "eventos",
        data: [
          { name: t("Allowed"), value: ok, color: "#3b82f6" },
          { name: t("Sites blocked"), value: r.totals.blocked, color: "#f59e0b" },
          { name: t("Viruses blocked"), value: r.totals.virus, color: "#f43f5e" },
        ],
      };
    }
    return {
      title: "Permitidas vs. negadas",
      center: n(r.totals.allowed + r.totals.denied),
      label: "conexões",
      data: [
        { name: t("Allowed"), value: r.totals.allowed, color: "#3b82f6" },
        { name: t("Denied"), value: r.totals.denied, color: "#0d9488" },
      ],
    };
  }, [r, kind, t]); // eslint-disable-line react-hooks/exhaustive-deps

  const box = (l: string, v: string, tone?: "warn" | "bad") => (
    <Card key={l} className="px-3 py-2.5">
      <p className={`text-lg font-semibold leading-6 tracking-tight tabular-nums ${tone === "bad" ? "text-rose-600 dark:text-rose-400" : tone === "warn" ? "text-amber-700 dark:text-amber-400" : "text-foreground"}`}>{v}</p>
      <p className="truncate text-[11px] text-muted-foreground" title={t(l)}>{t(l)}</p>
    </Card>
  );

  return (
    <div className="report space-y-4">
      <PageHeader title={t("Reports")} subtitle={`${t(KINDS.find((k) => k[0] === kind)?.[1] ?? "")} · ${single ? day(span[0]) : `${day(span[0])} ${t("to")} ${day(span[1])}`}`}>
        <Button size="sm" className="print:hidden" onClick={() => window.print()} disabled={!r}>
          <Printer className="mr-2 h-3.5 w-3.5" />{t("Print or save as PDF")}
        </Button>
      </PageHeader>
      <Alerts error={error} />

      <div className="flex flex-wrap items-center gap-2 print:hidden">
        <div className="inline-flex flex-wrap gap-1 rounded-lg border border-border bg-muted/40 p-1">
          {KINDS.map(([k, l]) => (
            <button
              key={k}
              type="button"
              aria-pressed={kind === k}
              onClick={() => setKind(k)}
              className={`rounded-md px-3 py-1.5 text-[12.5px] transition-colors duration-150 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary ${
                kind === k ? "bg-primary/15 font-semibold text-primary" : "font-medium text-muted-foreground hover:text-foreground"
              }`}
            >
              {t(l)}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
          <select className={`${fieldClass} !w-auto`} aria-label={t("Period")} value={range} onChange={(e) => { setRange(e.target.value); setSpan(RANGES.find((x) => x[0] === e.target.value)![2]()); }}>
            {RANGES.map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}
          </select>
          {range === "custom" && ([0, 1] as const).map((i) => (
            <input key={i} type="date" className={`${fieldClass} !w-auto`} aria-label={i ? t("End") : t("Start")} max={today()} value={span[i]} onChange={(e) => { if (!e.target.value) return; const s: [string, string] = i ? [span[0], e.target.value] : [e.target.value, span[1]]; if (s[0] <= s[1]) setSpan(s); }} />
          ))}
        </div>
      </div>

      {!r && !error && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 xl:grid-cols-8">
            {Array.from({ length: 8 }).map((_, i) => <SkeletonBlock key={i} className="h-[58px] w-full rounded-xl" />)}
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <SkeletonBlock className="h-60 w-full rounded-xl lg:col-span-2" />
            <SkeletonBlock className="h-60 w-full rounded-xl" />
          </div>
        </div>
      )}

      {r && <>
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 xl:grid-cols-8">
          {[
            box("Machines", n(r.totals.hosts)),
            box("Connections allowed", n(r.totals.allowed)),
            box("Connections denied", n(r.totals.denied), r.totals.denied > 0 ? "warn" : undefined),
            box("Sites opened", n(r.totals.web)),
            box("Data in the proxy", size(r.totals.bytes)),
            box("Sites blocked", n(r.totals.blocked), r.totals.blocked > 0 ? "warn" : undefined),
            box("Viruses blocked", n(r.totals.virus), r.totals.virus > 0 ? "bad" : undefined),
            box("Failed logins in the panel", n(r.auth.fail), r.auth.fail > 0 ? "bad" : undefined),
          ]}
        </div>

        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="p-4 lg:col-span-2">
            <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-[13px] font-semibold">{kind === "web" ? t("Sites opened") : t("Connections")} {single ? t("by hour") : t("by day")}</h2>
              {kind !== "web" && (
                <div className="flex gap-3 text-xs text-muted-foreground">
                  <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-sm" style={{ background: "var(--serie-in)" }} />{t("Allowed")}</span>
                  <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-sm" style={{ background: "var(--serie-out)" }} />{t("Denied")}</span>
                </div>
              )}
            </div>
            <div className="mt-2 h-48">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chart} margin={{ left: 0, right: 4, top: 6, bottom: 0 }} barGap={2}>
                  <CartesianGrid vertical={false} stroke="hsl(var(--border))" />
                  <XAxis dataKey="x" tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} tickLine={false} axisLine={false} minTickGap={12} />
                  <YAxis width={44} allowDecimals={false} tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} tickLine={false} axisLine={false} tickFormatter={(v: number) => (v >= 10_000 ? `${Math.round(v / 1000)}k` : n(v))} />
                  <Tooltip cursor={{ fill: "hsl(var(--muted) / 0.6)" }} contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12, color: "hsl(var(--popover-foreground))" }} itemStyle={{ color: "hsl(var(--popover-foreground))" }} />
                  <Bar isAnimationActive={false} dataKey="a" name={kind === "web" ? t("Sites opened") : t("Allowed")} fill="var(--serie-in)" radius={[4, 4, 0, 0]} maxBarSize={22} />
                  {kind !== "web" && <Bar isAnimationActive={false} dataKey="b" name={t("Denied")} fill="var(--serie-out)" radius={[4, 4, 0, 0]} maxBarSize={22} />}
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card className="flex flex-col justify-center p-4">
            <h2 className="mb-3 text-[13px] font-semibold">{donutInfo?.title}</h2>
            {donutInfo && <SeverityDonut size={126} centerValue={donutInfo.center} centerLabel={donutInfo.label} data={donutInfo.data} />}
          </Card>
        </div>

        <div className="grid items-start gap-4 lg:grid-cols-2">
          {show[kind].map((k) => all[k]).map((x) => {
            const isOpen = !!expanded[x.id];
            const limit = isOpen ? 50 : 10;
            const hasMore = x.rows.length > 10;
            return (
              <Card key={x.id} className={`flex flex-col overflow-hidden break-inside-avoid ${x.head.length > 3 ? "lg:col-span-2" : ""}`}>
                <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-2.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <h2 className="truncate text-[13px] font-semibold">{t(x.title)}</h2>
                    <span className="rounded-full border border-border bg-muted/50 px-2 py-0.5 text-[11px] font-medium tabular-nums text-muted-foreground">{n(x.rows.length)}</span>
                  </div>
                  {x.rows.length > 0 && (
                    <Button size="sm" variant="ghost" className="h-7 px-2 text-xs print:hidden" onClick={() => csv(x)}>
                      <Download className="mr-1 h-3.5 w-3.5" />CSV
                    </Button>
                  )}
                </div>
                {x.rows.length === 0 ? (
                  <p className="px-4 py-6 text-center text-[13px] text-muted-foreground">{t("Nothing in this period.")}</p>
                ) : (
                  <div className="max-h-[300px] overflow-auto print:max-h-none print:overflow-visible">
                    <table data-nostack className="w-full text-[13px]">
                      <thead className="sticky top-0 z-10 bg-card/95 backdrop-blur-sm">
                        <tr className="border-b border-border text-xs text-muted-foreground">
                          {x.head.map((h, i) => (
                            <th key={h} className={`whitespace-nowrap px-4 py-2 font-medium ${x.num?.includes(i) ? "text-right" : "text-left"}`}>{t(h)}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/80">
                        {x.rows.slice(0, limit).map((row, i) => (
                          <tr key={i} className="transition-colors duration-150 hover:bg-muted/40">
                            {row.map((c, j) => (
                              <td
                                key={j}
                                title={typeof c === "string" ? c : undefined}
                                className={`px-4 py-1.5 ${x.num?.includes(j) ? "whitespace-nowrap text-right tabular-nums" : "max-w-[260px] truncate print:max-w-none print:whitespace-normal"}`}
                              >
                                {c}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                {x.rows.length > 0 && (hasMore || x.rows.length > limit) && (
                  <div className="flex items-center justify-between gap-2 border-t border-border bg-muted/20 px-4 py-1.5 text-xs text-muted-foreground print:hidden">
                    <span className="tabular-nums">
                      {x.rows.length > limit
                        ? t("Showing the first {a} of {b}. The CSV has them all.", { a: limit, b: x.rows.length })
                        : `Mostrando ${Math.min(limit, x.rows.length)} de ${x.rows.length}`}
                    </span>
                    {hasMore && (
                      <button
                        type="button"
                        onClick={() => setExpanded((prev) => ({ ...prev, [x.id]: !isOpen }))}
                        className="inline-flex items-center gap-1 font-medium text-primary hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"
                      >
                        {isOpen ? (
                          <>Recolher (10)<ChevronUp className="h-3.5 w-3.5" aria-hidden="true" /></>
                        ) : (
                          <>Ver mais (até {Math.min(50, x.rows.length)})<ChevronDown className="h-3.5 w-3.5" aria-hidden="true" /></>
                        )}
                      </button>
                    )}
                  </div>
                )}
              </Card>
            );
          })}
        </div>
        <p className="text-xs text-muted-foreground">{t("Updated every 5 minutes, Brasília time.")} {r.first && t("History since {d}.", { d: day(r.first) })}</p>
      </>}
    </div>
  );
}
