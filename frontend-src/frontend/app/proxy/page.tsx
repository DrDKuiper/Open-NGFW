"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader } from "@/components/crud";
import TaskButton from "@/components/TaskButton";
import { IntelTag } from "@/components/IpIntel";
import { useIntel } from "@/lib/intel";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Row = { ts: number; client: string; status: number; bytes: number; method: string; url: string; denied: boolean };
type Filter = { enabled: boolean; blocked_categories: string[]; blocked_domains: string[]; allowed_domains: string[] };
const size = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} kB` : `${n} B`);

export default function ProxyPage() {
  const { t, locale } = useI18n();
  const [state, setState] = useState("");
  const [policy, setPolicy] = useState<Filter | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const [host, setHost] = useState("");
  const [q, setQ] = useState("");
  const [deniedOnly, setDeniedOnly] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const [s, l, w] = await Promise.all([
        fetch("/fix/status", { cache: "no-store" }).then((r) => r.json()),
        fetch("/intel/proxy-log", { cache: "no-store" }).then((r) => r.json()),
        http<{ settings: Filter }>("/webfilter/settings"),
      ]);
      setState(s.engine?.squid ?? ""); setRows(l.rows ?? []); setPolicy(w.settings); setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { setHost(window.location.hostname); load(); const i = setInterval(load, 10_000); return () => clearInterval(i); }, [load]);

  const intel = useIntel(useMemo(() => rows.map((r) => r.client), [rows]), { rdns: false, locale });
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return rows.filter((r) => (!deniedOnly || r.denied) && (!s || r.url.toLowerCase().includes(s) || r.client.includes(s) || intel[r.client]?.local?.hostname?.toLowerCase().includes(s))).slice(0, 200);
  }, [rows, q, deniedOnly, intel]);
  const clients = useMemo(() => {
    const m = new Map<string, { n: number; denied: number; bytes: number }>();
    rows.forEach((r) => { const c = m.get(r.client) ?? { n: 0, denied: 0, bytes: 0 }; c.n++; c.denied += r.denied ? 1 : 0; c.bytes += r.bytes; m.set(r.client, c); });
    return Array.from(m.entries()).sort((a, b) => b[1].n - a[1].n).slice(0, 8);
  }, [rows]);
  const on = state === "active";

  return (
    <div className="space-y-6">
      <PageHeader title={t("Proxy")} subtitle={t("Explicit web proxy: browsers configured to use it have their requests logged and filtered, including HTTPS, without decrypting it.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} />

      <p className="text-sm">{t("Status")}: {on ? <span className="font-medium text-emerald-700 dark:text-emerald-400">{t("Running")}</span> : <span className="font-medium text-amber-700 dark:text-amber-400">{t("Stopped")}</span>}</p>
      <div className="grid gap-4 lg:grid-cols-2">
        <TaskButton id="proxy-apply" label="Apply and start" busyLabel="Applying…" help="Builds the proxy configuration from the web filter policy and starts it. Run it again after changing the policy." />
        <TaskButton id="proxy-stop" label="Stop proxy" busyLabel="Stopping…" help="Stops the proxy and closes its port. Machines configured to use it lose web access until reconfigured." />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("How to use it on a machine")}</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p>{t("Set the proxy for HTTP and HTTPS in the system or browser (on a domain, through group policy):")}</p>
            <p className="font-mono">{host}:3128</p>
            <p className="text-muted-foreground">{t("Leave internal addresses and names out of the proxy (bypass list). The proxy refuses requests to the gateway itself.")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Policy")}</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            {policy && (policy.enabled
              ? <p>{t("Blocked categories")}: <span className="font-medium">{policy.blocked_categories.join(", ") || "—"}</span><br />{t("Always block")}: {policy.blocked_domains.length} · {t("Always allow")}: {policy.allowed_domains.length}</p>
              : <p className="text-amber-700 dark:text-amber-400">{t("The web filter is off: the proxy only logs and blocks nothing.")}</p>)}
            <Link href="/web-filter" className="text-primary underline-offset-4 hover:underline">{t("Change in the web filter")}</Link>
          </CardContent>
        </Card>
      </div>

      {clients.length > 0 && (
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Most active machines")}</CardTitle><p className="text-xs text-muted-foreground">{t("In the latest {n} requests", { n: rows.length })}</p></CardHeader>
          <CardContent className="grid gap-x-8 gap-y-1 text-sm sm:grid-cols-2">
            {clients.map(([ip, c]) => <div key={ip} className="flex flex-wrap justify-between gap-x-3"><span><span className="font-mono">{ip}</span><IntelTag intel={intel[ip]} /></span><span className="whitespace-nowrap tabular-nums text-muted-foreground">{c.n} · {t("{n} blocked", { n: c.denied })} · {size(c.bytes)}</span></div>)}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">{t("Access log")}</CardTitle>
          <div className="flex flex-wrap items-center gap-4 pt-2">
            <Input className="max-w-sm" placeholder={t("Search by address, machine or site")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Search by address, machine or site")} />
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={deniedOnly} onChange={(e) => setDeniedOnly(e.target.checked)} />{t("Blocked only")}</label>
          </div>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="py-2 pr-3">{t("Time")}</th><th className="pr-3">{t("Machine")}</th><th className="pr-3">{t("Result")}</th><th className="pr-3">{t("Address accessed")}</th><th className="text-right">{t("Size")}</th></tr></thead>
            <tbody>{shown.map((r, i) => (
              <tr key={`${r.ts}-${i}`} className="border-b border-border/60">
                <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums">{new Date(r.ts).toLocaleString(locale)}</td>
                <td className="whitespace-nowrap pr-3"><span className="font-mono text-xs">{r.client}</span><IntelTag intel={intel[r.client]} /></td>
                <td className={`whitespace-nowrap pr-3 ${r.denied ? "font-medium text-rose-600 dark:text-rose-400" : ""}`}>{r.denied ? t("Blocked") : r.status}</td>
                <td className="max-w-md truncate pr-3 font-mono text-xs" title={r.url}>{r.method === "CONNECT" ? `https://${r.url.replace(/:443$/, "")}` : r.url}</td>
                <td className="whitespace-nowrap text-right tabular-nums">{size(r.bytes)}</td>
              </tr>))}
            </tbody>
          </table>
          {shown.length === 0 && <p className="py-4 text-sm text-muted-foreground">{t("No requests recorded.")}</p>}
        </CardContent>
      </Card>
    </div>
  );
}
