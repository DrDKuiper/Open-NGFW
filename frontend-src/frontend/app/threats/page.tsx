"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { ArrowRight, Loader2 } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { PageHeader, SwitchButton } from "@/components/crud";
import { FirewallNote } from "@/components/PolicyBar";
import CrudSection from "@/components/CrudSection";
import { IpfixSankey, LivePipeline, PipeState, PipelineNode, SankeyTriple, SeverityDonut } from "@/components/charts/SocCharts";
import { http } from "@/lib/http";
import { IpsFeed, errText, ipsFeed } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Feed = { id: number; name: string; feed_type: string; url: string; action: string; enabled: boolean; entry_count: number; last_synced: string | null; last_error: string | null };
type FixStatus = { engine: { suricata: string; unbound: string; squid: string } | null };
type NetflowMini = { total: { bytes: number; n: number }; triples?: SankeyTriple[] };

const fmtBytes = (b: number) => {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i >= 2 ? 1 : 0)} ${u[i]}`;
};

export default function ThreatsPage() {
  const { t, locale } = useI18n();
  const [feeds, setFeeds] = useState<Feed[]>([]);
  const [day, setDay] = useState<IpsFeed["day"] | null>(null);
  const [fix, setFix] = useState<FixStatus | null>(null);
  const [flow, setFlow] = useState<NetflowMini | null>(null);

  useEffect(() => {
    ipsFeed(1).then((r) => setDay(r.day)).catch(() => {});
    fetch("/fix/status", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then(setFix).catch(() => {});
    fetch("/intel/netflow?minutes=60", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then(setFlow).catch(() => {});
  }, []);

  const fmt = (s: string | null) => (s ? new Date(/Z|[+-]\d\d:/.test(s) ? s : s.replace(" ", "T") + "Z").toLocaleString(locale) : "—");
  const on = feeds.filter((f) => f.enabled);
  const totalInd = on.reduce((a, f) => a + f.entry_count, 0);
  const maxInd = Math.max(1, ...on.map((f) => f.entry_count));
  const totalAlerts = day ? day.counts.critical + day.counts.high + day.counts.medium : 0;
  const n = (x: number) => x.toLocaleString(locale);
  const unit = (s?: string): PipeState => (!s ? "off" : s === "active" ? "ok" : "bad");

  const nodes: PipelineNode[] = useMemo(() => [
    { id: "wan", label: "WAN", detail: flow ? `${n(flow.total.n)} fluxos (1h)` : "Borda IPFIX", state: flow && flow.total.n > 0 ? "ok" : "off", href: "/traffic-monitor/flows" },
    { id: "fw", label: "Firewall / Listas", detail: `${n(totalInd)} IPs em uso`, state: on.length ? "ok" : "warn", href: "/firewall/rules" },
    { id: "ips", label: "Suricata IPS", detail: day ? `${n(totalAlerts)} alertas (24h)` : "Aguardando", state: unit(fix?.engine?.suricata), href: "/ips/logs" },
    { id: "proxy", label: "Proxy / App-ID", detail: fix?.engine?.squid === "active" ? "Ativo (SNI L7)" : fix?.engine ? "Parado" : "—", state: !fix?.engine ? "off" : fix.engine.squid === "active" ? "ok" : "warn", href: "/traffic-monitor/apps" },
    { id: "lan", label: "LAN", detail: flow ? fmtBytes(flow.total.bytes) : "Rede interna", state: "ok", href: "/threats/ndr" },
  ], [day, fix, flow, on.length, totalAlerts, totalInd]);

  return (
    <div className="space-y-5">
      <PageHeader title={t("Threat response")} subtitle={t("Known malicious addresses and what the IPS saw in the last 24 hours.")} />
      <FirewallNote />

      <LivePipeline nodes={nodes} title="Fluxo de inspeção em tempo real" />

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="p-4">
          <div className="mb-3 flex items-center justify-between gap-2">
            <h2 className="text-[13px] font-semibold">{t("Threat indicators")}</h2>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
              {n(on.length)} / {n(feeds.length)} {t("Active").toLowerCase()}
            </span>
          </div>
          <p className="text-3xl font-semibold tracking-tight tabular-nums">{n(totalInd)}</p>
          <p className="mt-0.5 text-xs text-muted-foreground">{t("IPs and networks in use")}</p>
          <div className="mt-4 space-y-2.5">
            {on.slice(0, 4).map((f) => (
              <div key={f.id} className="text-xs">
                <div className="mb-1 flex justify-between gap-2">
                  <span className="truncate font-medium text-foreground">{f.name}</span>
                  <span className="tabular-nums text-muted-foreground">{n(f.entry_count)}</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                  <div className="h-full rounded-full bg-primary transition-[width] duration-500 ease-out motion-reduce:transition-none" style={{ width: `${Math.max(2, Math.round((f.entry_count / maxInd) * 100))}%` }} />
                </div>
              </div>
            ))}
            {on.length === 0 && <p className="text-xs text-muted-foreground">{t("No reputation lists.")}</p>}
          </div>
        </Card>

        <Card className="p-4">
          <div className="mb-3 flex items-center justify-between gap-2">
            <h2 className="text-[13px] font-semibold">{t("IPS alerts in 24 hours")}</h2>
            <Link href="/ips/logs" className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">
              {t("View IPS log")}<ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          </div>
          <SeverityDonut
            size={128}
            centerValue={day ? n(totalAlerts) : "—"}
            centerLabel="total"
            data={[
              { name: t("Critical"), value: day?.counts.critical ?? 0, color: "#f43f5e" },
              { name: t("High"), value: day?.counts.high ?? 0, color: "#f59e0b" },
              { name: t("Medium"), value: day?.counts.medium ?? 0, color: "#10b981" },
            ]}
          />
        </Card>

        <Card className="p-4">
          <div className="mb-2 flex items-center justify-between gap-2">
            <h2 className="text-[13px] font-semibold">Fluxo IPFIX (1 h)</h2>
            <Link href="/traffic-monitor/flows" className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">
              Abrir fluxos<ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          </div>
          <IpfixSankey triples={flow?.triples ?? []} compact emptyText="Nenhum fluxo IPFIX na última hora." />
        </Card>
      </div>

      <CrudSection<Feed>
        title="Reputation lists" subtitle="Third-party lists of malicious addresses. Synchronizing downloads the list again from its URL."
        endpoint="/ngfw/threat-feeds" createLabel="New list" emptyText="No reputation lists."
        onChange={setFeeds}
        columns={[
          { label: "Name", render: (r) => <span className="font-medium">{r.name}</span> },
          { label: "Entries", render: (r) => <span className="tabular-nums">{n(r.entry_count)}</span> },
          { label: "Action", render: (r) => (
            <span className={`inline-flex rounded-md border px-2 py-0.5 text-xs font-medium ${r.action === "reject" ? "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300" : "border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-300"}`}>
              {t(r.action === "reject" ? "reject" : "drop")}
            </span>
          ) },
          { label: "Last sync", render: (r) => <span className="text-xs tabular-nums">{fmt(r.last_synced)}{r.last_error ? <span className="block text-rose-600 dark:text-rose-400">{r.last_error}</span> : null}</span> },
          { label: "Synchronization", render: (r) => {
            const bad = r.last_error || !r.entry_count;
            return (
              <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${!r.enabled ? "border-border bg-muted text-muted-foreground" : bad ? "border-rose-500/30 bg-rose-500/15 text-rose-700 dark:text-rose-300" : "border-emerald-500/25 bg-emerald-500/15 text-emerald-800 dark:text-emerald-300"}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${!r.enabled ? "bg-slate-400" : bad ? "bg-rose-500" : "bg-emerald-500"}`} aria-hidden="true" />
                {!r.enabled ? t("Off") : bad ? t("Failure") : t("Success")}
              </span>
            );
          } },
        ]}
        fields={[
          { key: "name", label: "Name", placeholder: "Spamhaus DROP", required: true },
          { key: "url", label: "URL", placeholder: "https://…", required: true, help: "Plain text, one IP or CIDR per line." },
          { key: "feed_type", label: "Type", type: "select", initial: "ip_list", half: true, options: [{ value: "ip_list", label: "IP list" }, { value: "cidr_list", label: "CIDR list" }] },
          { key: "action", label: "Action", type: "select", initial: "drop", half: true, options: [{ value: "drop", label: "drop" }, { value: "reject", label: "reject" }] },
        ]}
        rowActions={(r, reload) => <FeedActions feed={r} reload={reload} />}
      />
    </div>
  );
}

function FeedActions({ feed, reload }: { feed: Feed; reload: () => Promise<void> }) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const run = async (fn: () => Promise<unknown>) => { setBusy(true); setErr(""); try { await fn(); await reload(); } catch (e) { setErr(errText(e)); } finally { setBusy(false); } };
  return (
    <>
      {err && <span className="max-w-[180px] truncate text-xs text-rose-600" title={err}>{err}</span>}
      <Button size="sm" variant="outline" disabled={busy} onClick={() => run(() => http(`/ngfw/threat-feeds/${feed.id}/sync`, { method: "POST" }))}>{busy ? <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" /> : t("Synchronize")}</Button>
      <SwitchButton on={feed.enabled} label={feed.name} disabled={busy} onClick={() => run(() => http(`/ngfw/threat-feeds/${feed.id}/toggle`, { method: "PUT" }))} />
    </>
  );
}
