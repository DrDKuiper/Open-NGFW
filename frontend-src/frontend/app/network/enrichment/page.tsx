"use client";

import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Globe2, Loader2, RefreshCw, Search } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, SwitchButton } from "@/components/crud";
import TaskButton from "@/components/TaskButton";
import { IntelDetails } from "@/components/IpIntel";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Module = { id: string; name: string; description: string; enabled: boolean; status: string; last_synced: string | null; last_summary: string | null; last_error: string | null; config: Record<string, unknown> };
type Geo = { available: boolean; updated_at: string | null; edition: string | null };

// O que cada módulo de descoberta do Open-NGFW faz NA REDE. "active" = envia pacotes a outros equipamentos;
// "external" = manda dados para fora do gateway.
const INFO: Record<string, { title: string; what: string; risk?: "active" | "external" }> = {
  lldp: { title: "LLDP / CDP neighbors", what: "Listens to LLDP/CDP frames to find the switch and port this gateway is connected to. Passive." },
  subnet_discovery: { title: "Subnet discovery", what: "Sweeps the local subnets (ARP and TCP probes) every 15 minutes to list the devices.", risk: "active" },
  mac_lookup: { title: "Manufacturer by MAC", what: "Looks up the manufacturer of each MAC address in the IEEE registry. Local, no traffic." },
  dns_enrichment: { title: "Reverse DNS of hosts", what: "Asks the DNS server for the name of each discovered address (PTR queries)." },
  port_scan: { title: "Port scan", what: "Connects to SSH, Telnet, HTTP, SMB, RDP, SQL and other ports of internal hosts and reads their banners.", risk: "active" },
  snmp: { title: "SNMP queries", what: "Queries switches and hosts with SNMP (community configured in the module).", risk: "active" },
  geoip: { title: "GeoIP of the backend (ipwho.is)", what: "Sends each public address seen in the connections to the ipwho.is service on the internet to find its country and provider. The panel's own enrichment uses the offline database above and does not need this.", risk: "external" },
  netdisco: { title: "Netdisco integration", what: "Reads switches, VLANs and MAC tables from a Netdisco server, when configured." },
  auto_topology: { title: "Topology", what: "Combines the data above into a network map. Local, no traffic." },
};

export default function EnrichmentPage() {
  const { t, locale } = useI18n();
  const [mods, setMods] = useState<Module[]>([]);
  const [geo, setGeo] = useState<Geo | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");
  const [q, setQ] = useState("");
  const [ip, setIp] = useState("");

  const load = useCallback(async () => {
    try {
      setMods(await http<Module[]>("/discovery/modules"));
      const r = await fetch("/intel/status", { cache: "no-store" }); if (r.ok) setGeo(await r.json());
      setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const say = (m: string) => { setNotice(m); setTimeout(() => setNotice(""), 5000); };

  const toggle = async (m: Module) => {
    setBusy(m.id);
    try { await http(`/discovery/modules/${m.id}`, { method: "PUT", body: JSON.stringify({ enabled: !m.enabled, trigger_sync: false }) }); say(m.enabled ? t("Module turned off.") : t("Module turned on.")); await load(); }
    catch (e) { setError(errText(e)); } finally { setBusy(""); }
  };
  const sync = async (m: Module) => {
    setBusy(m.id);
    try { await http(`/discovery/modules/${m.id}/sync`, { method: "POST" }); say(t("Run finished.")); await load(); }
    catch (e) { setError(errText(e)); } finally { setBusy(""); }
  };
  const fmt = (s: string | null) => (s ? new Date(s).toLocaleString(locale) : "—");

  return (
    <div className="space-y-6">
      <PageHeader title={t("Discovery and enrichment")} subtitle={t("Where the extra information about addresses comes from: offline GeoIP, reverse DNS, network inventory and reputation lists.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2"><CardTitle className="flex items-center gap-2 text-base"><Globe2 className="h-4 w-4" />{t("Offline GeoIP")}</CardTitle>
            <p className="text-sm text-muted-foreground">{t("Country and network (ASN) of public addresses, from a database stored on the gateway. Updated monthly.")}</p></CardHeader>
          <CardContent className="space-y-3 text-sm">
            <p>{geo?.available ? <span className="font-medium text-emerald-700 dark:text-emerald-400">{t("Installed")}</span> : <span className="font-medium text-amber-700 dark:text-amber-400">{t("Not installed")}</span>}
              {geo?.edition && <> · DB-IP Lite {geo.edition} · {t("updated {when}", { when: fmt(geo.updated_at) })}</>}</p>
            <p className="text-xs text-muted-foreground"><a href="https://db-ip.com" target="_blank" rel="noopener noreferrer" className="underline-offset-4 hover:underline">IP Geolocation by DB-IP</a> · CC BY 4.0</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Look up an address")}</CardTitle><p className="text-sm text-muted-foreground">{t("Country, network, reverse DNS and, for internal addresses, what the discovery found.")}</p></CardHeader>
          <CardContent className="space-y-3">
            <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); setIp(q.trim()); }}>
              <Input className="text-base sm:text-sm" placeholder="8.8.8.8 / 10.0.3.10" value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("IP address")} />
              <Button type="submit" variant="outline" disabled={!q.trim()}><Search className="mr-2 h-4 w-4" />{t("Look up")}</Button>
            </form>
            {ip && <IntelDetails key={ip} ip={ip} title="Result" />}
          </CardContent>
        </Card>
      </div>
      <TaskButton id="geoip-update" label="Update GeoIP database now" busyLabel="Downloading…" help="Downloads this month's DB-IP Lite databases (country and ASN, about 20 MB) and swaps them only if they are valid. It also runs by itself every month." />

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Discovery modules of Open-NGFW")}</CardTitle>
          <p className="text-sm text-muted-foreground">{t("They run in the background in the backend. Modules marked \"active\" send packets to other equipment on the network; \"external\" sends data out of the gateway.")}</p></CardHeader>
        <CardContent className="divide-y divide-border p-0">
          {mods.map((m) => {
            const info = INFO[m.id] ?? { title: m.name, what: m.description };
            return (
              <div key={m.id} className="flex flex-col gap-3 px-6 py-4 lg:flex-row lg:items-center">
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-2 font-medium">{t(info.title)}
                    {info.risk && <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium ${info.risk === "active" ? "bg-amber-500/15 text-amber-800 dark:text-amber-300" : "bg-rose-500/15 text-rose-700 dark:text-rose-300"}`}><AlertTriangle className="h-3 w-3" />{t(info.risk === "active" ? "active" : "external")}</span>}
                  </p>
                  <p className="mt-0.5 text-sm text-muted-foreground">{t(info.what)}</p>
                  <p className="mt-1 text-xs text-muted-foreground">{t("Last run")}: {fmt(m.last_synced)}{m.last_summary ? ` · ${m.last_summary}` : ""}{m.last_error ? ` · ${m.last_error}` : ""}</p>
                </div>
                <div className="flex flex-none items-center gap-2">
                  {busy === m.id && <Loader2 className="h-4 w-4 animate-spin text-muted-foreground motion-reduce:animate-none" />}
                  <Button size="sm" variant="outline" onClick={() => sync(m)} disabled={!!busy || !m.enabled}>{t("Run now")}</Button>
                  <SwitchButton on={m.enabled} label={t(info.title)} disabled={!!busy} onClick={() => toggle(m)} />
                </div>
              </div>
            );
          })}
          {mods.length === 0 && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{t("Loading…")}</p>}
        </CardContent>
      </Card>
    </div>
  );
}
