"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { Cable, Layers, Pencil, Plus, RefreshCw, Shield } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alerts, DeleteButton, PageHeader } from "@/components/crud";
import TaskButton from "@/components/TaskButton";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { Nic, Reg, Sys, bits, kindLabel, loadInterfaces } from "@/lib/interfaces";
import { Rule, loadRules } from "@/lib/policy";
import { size, useStats } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

const TABS = [["all", "All"], ["port", "Ports"], ["vpn", "VPN"], ["software", "VLAN and bridge"]] as const;

export default function InterfacesPage() {
  const { t, locale } = useI18n();
  const [sys, setSys] = useState<Sys | null>(null);
  const [regs, setRegs] = useState<Reg[]>([]);
  const [error, setError] = useState("");
  const [rules, setRules] = useState<Rule[]>([]);
  const { stats } = useStats();
  useEffect(() => { loadRules().then(setRules).catch(() => {}); }, []);
  const [saved, setSaved] = useState(false);
  const [tab, setTab] = useState<(typeof TABS)[number][0]>("all");
  const [rates, setRates] = useState<Record<string, { rx: number; tx: number }>>({});
  const prev = useRef<Record<string, { rx: number; tx: number; at: number }>>({});
  const [now, setNow] = useState(Date.now());

  const load = useCallback(async () => {
    try {
      const { sys: s, regs: r } = await loadInterfaces();
      const at = Date.now();
      const next: Record<string, { rx: number; tx: number }> = {};
      s.interfaces.forEach((n) => {
        const p = prev.current[n.name];
        if (p && at > p.at) next[n.name] = { rx: (Math.max(0, n.rx - p.rx) * 8000) / (at - p.at), tx: (Math.max(0, n.tx - p.tx) * 8000) / (at - p.at) };
        prev.current[n.name] = { rx: n.rx, tx: n.tx, at };
      });
      setRates(next); setSys(s); setRegs(r); setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => {
    setSaved(new URLSearchParams(window.location.search).has("saved"));
    load();
    const i = setInterval(load, 5000); const c = setInterval(() => setNow(Date.now()), 1000);
    return () => { clearInterval(i); clearInterval(c); };
  }, [load]);

  const reg = (name: string) => regs.find((r) => r.name === name);
  const remove = async (id: number) => { try { await http(`/network/interfaces/${id}`, { method: "DELETE" }); await load(); } catch (e) { setError(errText(e)); } };
  const answer = async (id: "net-confirm" | "net-rollback") => {
    const r = await fetch("/fix/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) }).catch(() => null);
    if (!r?.ok) setError(t("Could not send the request. Check that gk-ngfw-fix is installed on the gateway."));
    else setTimeout(load, 2500);
  };
  const shown = sys?.interfaces.filter((n) => {
    if (tab === "all") return true;
    if (tab === "port") return n.kind === "virtual" || n.kind === "physical";
    if (tab === "vpn") return n.kind === "vpn";
    return n.kind === "software";
  }) ?? [];
  const wgPeers = Object.values(stats?.vpn.wireguard ?? {});
  const wgOnline = wgPeers.filter((p) => p.handshake > 0 && Date.now() / 1000 - p.handshake < 180).length;
  const orphans = sys ? regs.filter((r) => !sys.interfaces.some((n) => n.name === r.name)) : [];
  const noUplink = !!sys && !sys.interfaces.some((n) => { const c = n.saved?.ipv4; return c ? c.mode === "dhcp" || (c.mode === "static" && !!c.gateway) : !!n.gateway; });
  const left = sys?.pending ? Math.max(0, Math.round(sys.pending.deadline - now / 1000)) : 0;
  const mode = (n: Nic) => {
    if (n.kind === "vpn") return n.driver === "wireguard" ? "Túnel WireGuard" : n.driver === "openvpn" ? "Túnel OpenVPN" : "Túnel Tailscale";
    const m = n.saved?.ipv4?.mode; return m === "dhcp" ? "DHCP" : m === "off" ? t("Disabled") : n.ipv4.length ? t("Static") : t("Not configured");
  };
  const line = "block text-[13px] text-muted-foreground";

  return (
    <div className="space-y-5">
      <PageHeader title={t("Interfaces")} subtitle={sys ? sys.hypervisor === "none" ? t("Dedicated hardware: {m}", { m: sys.machine }) : t("Virtual machine: {m}", { m: sys.machine }) : t("Loading…")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
        <Button size="sm" asChild><Link href="/network/vlan"><Plus className="mr-2 h-3.5 w-3.5" />{t("Add VLAN")}</Link></Button>
      </PageHeader>
      <Alerts error={error} notice={saved ? t("Saved. Use “Apply to the network” to make it take effect.") : ""} />
      {sys?.pending && (
        <div role="alert" className="flex flex-col gap-3 rounded-md border border-amber-500/50 bg-amber-500/10 p-4 text-sm sm:flex-row sm:items-center">
          <p className="flex-1">{t("Network change waiting for confirmation. If nobody confirms in {s} s, the previous configuration comes back.", { s: left })} <a className="font-mono underline" href={`${sys.pending.url}/network/interfaces`}>{sys.pending.url}</a></p>
          <Button onClick={() => answer("net-confirm")}>{t("Confirm")}</Button>
          <Button variant="outline" onClick={() => answer("net-rollback")}>{t("Undo now")}</Button>
        </div>
      )}

      <div className="inline-flex flex-wrap gap-1 rounded-lg border border-border bg-muted/40 p-1" role="group" aria-label={t("Type")}>
        {TABS.map(([v, l]) => <button key={v} aria-pressed={tab === v} onClick={() => setTab(v)} className={`rounded-md px-3 py-1.5 text-[12.5px] transition-colors duration-150 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary ${tab === v ? "bg-primary/15 font-semibold text-primary" : "font-medium text-muted-foreground hover:text-foreground"}`}>{t(l)}</button>)}
      </div>

      <Card className="relative overflow-x-auto">
        <table className="w-full min-w-[1180px] text-sm">
          <thead><tr className="border-b border-border bg-muted/50 text-left text-xs text-muted-foreground">
            <th className="px-4 py-2 font-medium">{t("Interface")}</th><th className="px-3 py-2 font-medium">{t("Status / speed")}</th><th className="px-3 py-2 font-medium">{t("IP address")}</th>
            <th className="px-3 py-2 font-medium">Gateway</th><th className="px-3 py-2 font-medium">Hardware</th><th className="px-3 py-2 font-medium">{t("Traffic now")}</th><th className="px-3 py-2 font-medium">{t("Total since boot")}</th><th className="px-3 py-2 font-medium">{t("Rules")}</th><th className="px-4 py-2"><span className="sr-only">{t("Edit")}</span></th>
          </tr></thead>
          <tbody className="divide-y divide-border">
            {shown.map((n) => {
              const r = reg(n.name); const href = `/network/interfaces/${encodeURIComponent(n.name)}`;
              const Icon = n.kind === "vpn" ? Shield : n.kind === "software" ? Layers : Cable;
              const badgeColor = n.kind === "vpn" ? "bg-emerald-600" : r?.role === "WAN" ? "bg-amber-600" : r?.role === "DMZ" ? "bg-slate-600" : "bg-blue-600";
              return (
                <tr key={n.name} className="align-top transition-colors hover:bg-muted/40">
                  <td className="px-4 py-3"><div className="flex gap-3">
                    <span className={`flex h-8 w-8 flex-none items-center justify-center rounded-lg text-white ${badgeColor}`}><Icon className="h-4 w-4" aria-hidden="true" /></span>
                    <span><Link href={href} className="font-semibold underline-offset-2 hover:underline">{r?.alias || n.name}</Link>
                      <span className={line}>{r?.role ?? t("No zone")}{n.management ? ` · ${t("Management")}` : ""}</span></span>
                  </div></td>
                  <td className="px-3 py-3"><span className="flex items-center gap-1.5"><span className={`h-2 w-2 rounded-full ${n.carrier ? "bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" />{n.carrier ? t("Connected") : t("Disconnected")}</span>
                    <span className={line}>{n.kind === "vpn" ? `${n.mtu ? `MTU ${n.mtu}` : "Túnel"}${n.driver === "wireguard" ? ` · ${wgOnline}/${wgPeers.length} peers` : ""}` : n.speed ? `${n.speed} Mb/s` : n.kind === "virtual" ? t("speed not reported by the virtual adapter") : "—"}</span></td>
                  <td className="px-3 py-3"><span className="tabular-nums">{n.ipv4.join(", ") || t("no address")}</span><span className={line}>{mode(n)}</span>
                    {n.ipv6.filter((a) => !a.startsWith("fe80")).map((a) => <span key={a} className={`${line} break-all`}>{a}</span>)}</td>
                  <td className="px-3 py-3 tabular-nums">{n.gateway ?? "—"}{n.gateway6 && <span className={line}>{n.gateway6}</span>}</td>
                  <td className="px-3 py-3">{n.name}<span className={line}>{sys && kindLabel(n, sys.hypervisor, t)}</span>{n.mac && n.mac !== "00:00:00:00:00:00" && <span className={`${line} font-mono !text-xs`}>{n.mac}</span>}</td>
                  <td className="whitespace-nowrap px-3 py-3 tabular-nums">{rates[n.name] ? <>↓ {bits(rates[n.name].rx)}<span className={line}>↑ {bits(rates[n.name].tx)}</span></> : "…"}</td>
                  <td className="whitespace-nowrap px-3 py-3 tabular-nums" title={t("{a} packets received, {b} sent", { a: n.rx_packets.toLocaleString(locale), b: n.tx_packets.toLocaleString(locale) })}>↓ {size(n.rx)}<span className={line}>↑ {size(n.tx)}</span><span className={`${line} !text-xs ${n.errors ? "!text-rose-600" : ""}`}>{t("{e} errors · {d} dropped", { e: n.errors.toLocaleString(locale), d: n.dropped.toLocaleString(locale) })}</span></td>
                  <td className="px-3 py-3 tabular-nums">{n.kind === "vpn" ? (stats?.ext_rules?.filter((x) => x.source === "vpn").length ?? 0) : rules.filter((r) => r.in_interface === n.name || r.out_interface === n.name).length}</td>
                  <td className="px-4 py-3 text-right"><Button variant="outline" size="sm" asChild><Link href={href} aria-label={`${t("Edit")} ${r?.alias || n.name}`}><Pencil className="mr-1.5 h-3.5 w-3.5" />{n.kind === "vpn" ? "Monitorar" : t("Edit")}</Link></Button></td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {shown.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{sys ? t("No interface of this type.") : t("Loading…")}</p>}
      </Card>

      {noUplink && <p role="note" className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">{t("With the saved settings no interface has a gateway: the server will have no internet access (updates and proxy stop). Set the gateway on the WAN interface before applying.")}</p>}
      <TaskButton id="net-apply" label="Apply to the network" busyLabel="Applying…" help="Applies the saved addresses. A change to the management interface must be confirmed within 5 minutes, otherwise it is undone." />

      {orphans.length > 0 && (
        <Card className="p-4 text-sm"><h2 className="mb-2 font-semibold">{t("Registered but not present on this machine")}</h2>
          {orphans.map((r) => <div key={r.id} className="flex items-center justify-between py-1"><span className="font-mono">{r.name}</span><DeleteButton label={r.name} busy={false} onConfirm={() => remove(r.id)} /></div>)}</Card>
      )}
    </div>
  );
}
