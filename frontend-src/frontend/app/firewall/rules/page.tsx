"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Ban, Check, Copy, FlaskConical, Plus, RotateCcw, X } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, DeleteButton, PageHeader, SwitchButton, fieldClass } from "@/components/crud";
import PolicyBar from "@/components/PolicyBar";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import PolicyTester from "@/components/PolicyTester";
import { ACTION, Rule, SCOPE, Zone, dstOf, loadRules, loadZones, portOf, show, sportsOf, srcOf } from "@/lib/policy";
import { resetCounters, size, useStats } from "@/lib/stats";
import { describe, protoName, readExtra } from "@/lib/rule-extra";
import { ZoneDef, loadZoneDefs, specName } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

const SRC_BADGE: Record<string, string> = {
  vpn: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  dns: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  fluxos: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300",
  espelho: "border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300",
  system: "border-border bg-muted text-muted-foreground",
};
const SRC_NAME: Record<string, string> = { vpn: "VPN", dns: "DNS", fluxos: "IPFIX", espelho: "Espelho", system: "Sistema" };
const SRC_HREF: Record<string, string> = { vpn: "/vpn", dns: "/network/dns", fluxos: "/traffic-monitor/flows", espelho: "/ips", system: "/network/interfaces" };

const ICON = { Allow: Check, Deny: X, Drop: Ban };
const TILE = { Allow: "bg-emerald-600", Deny: "bg-amber-600", Drop: "bg-rose-600" };
const TEXT = { Allow: "text-emerald-700 dark:text-emerald-400", Deny: "text-amber-700 dark:text-amber-400", Drop: "text-rose-700 dark:text-rose-400" };
const EMPTY = { action: "", from: "", to: "", status: "", q: "" };
const iconBtn = "rounded p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground disabled:opacity-30 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary";

export default function RulesPage() {
  const { t } = useI18n();
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [zones, setZones] = useState<Zone[]>([]);
  const [defs, setDefs] = useState<ZoneDef[]>([]);
  const [ipsBlocks, setIpsBlocks] = useState(false);
  const [error, setError] = useState("");
  const { stats, reload: reloadStats } = useStats();
  const [zero, setZero] = useState(false);
  const [f, setF] = useState(EMPTY);
  const [sel, setSel] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [test, setTest] = useState(false);

  const load = useCallback(async () => { try { setRules(await loadRules()); setError(""); } catch (e) { setError(errText(e)); setRules((r) => r ?? []); } }, []);
  useEffect(() => {
    if (new URLSearchParams(window.location.search).has("test")) setTest(true);
    load(); loadZones().then(setZones).catch(() => {}); loadZoneDefs().then(setDefs).catch(() => {});
    http<{ settings: { mode: string } }>("/ips/overview").then((r) => setIpsBlocks(r.settings.mode === "ips")).catch(() => {});
  }, [load]);
  const run = async (fn: () => Promise<unknown>) => { setBusy(true); try { await fn(); } catch (e) { setError(errText(e)); } finally { await load().catch(() => {}); setBusy(false); } };

  const zone = (i: string | null) => specName(i, zones, t("Any zone"));
  const host = (s: string[], inv: boolean) => (!s.length ? t("Any host") : `${inv ? t("except") + " " : ""}${s.length > 3 ? `${show(s.slice(0, 2)).replace(/,/g, ", ")} ${t("and {n} more", { n: s.length - 2 })}` : show(s).replace(/,/g, ", ")}`);
  const not = (on: boolean | undefined, s: string) => (on ? `${t("except")} ${s}` : s);
  const what = (r: Rule) => { const x = readExtra(r), p = portOf(r) && not(x.dportInv, portOf(r)); if (r.protocol === "Any" && x.proto !== undefined) return protoName(x.proto); return r.protocol === "Any" && !p ? t("Any service") : `${r.protocol === "Any" ? "" : r.protocol + " "}${p}`.trim(); };
  // lista longa de portas: as primeiras e quantas faltam; a lista inteira fica na dica e na regra
  const short = (w: string) => { const p = w.split(","); return p.length > 6 ? `${p.slice(0, 4).join(", ")} ${t("and {n} more", { n: p.length - 4 })}` : p.join(", "); };
  const shown = useMemo(() => (rules ?? []).filter((r) => {
    const s = f.q.trim().toLowerCase();
    return (!f.action || r.action === f.action) && (!f.from || r.in_interface === f.from) && (!f.to || r.out_interface === f.to) && (!f.status || (f.status === "on") === r.enabled)
      && (!s || `${r.id} ${r.name} ${r.comment ?? ""} ${srcOf(r).join(" ")} ${dstOf(r).join(" ")} ${r.protocol} ${portOf(r)}`.toLowerCase().includes(s));
  }), [rules, f]);
  const filtered = Object.values(f).some(Boolean);
  const picked = shown.filter((r) => sel.includes(r.id));
  const bulk = (what: "off" | "del") => run(async () => { for (const r of picked) { if (what === "del") await http(`/rules/${r.id}`, { method: "DELETE" }); else if (r.enabled) await http(`/rules/${r.id}/toggle`, { method: "PUT" }); } setSel([]); });
  const badge = (label: string, on: boolean, title: string) => on && <span key={label} title={title} className="rounded border border-blue-600 bg-blue-600 px-1 text-[10px] font-medium leading-4 text-white">{label}</span>;
  const select = (k: "action" | "from" | "to" | "status", label: string, opts: [string, string][]) => <select className={`${fieldClass} !w-auto`} aria-label={label} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })}><option value="">{label}</option>{opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>;
  const zoneOpts: [string, string][] = [...defs.map((d): [string, string] => [d.name, d.name]), ...zones.map((z): [string, string] => [z.iface, `${z.zone} · ${z.alias}`])];

  return (
    <div className="space-y-4">
      <PageHeader title={t("Firewall rules")} subtitle={t("Evaluated from top to bottom: the first rule that matches decides. What no rule allows is dropped.")}>
        <Button variant="outline" size="sm" aria-expanded={test} onClick={() => setTest(!test)}><FlaskConical className="mr-2 h-3.5 w-3.5" />{t("Test the policy")}</Button>
        <Button size="sm" asChild><Link href="/firewall/rules/new"><Plus className="mr-2 h-3.5 w-3.5" />{t("Add rule")}</Link></Button>
      </PageHeader>
      <PolicyBar />
      <Alerts error={error} />
      {test && <PolicyTester />}

      <Card>
        <div className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/40 p-2.5">
          {select("action", t("Action"), (["Allow", "Deny", "Drop"] as const).map((a) => [a, t(ACTION[a])]))}
          {select("from", t("Source zone"), zoneOpts)}{select("to", t("Destination zone"), zoneOpts)}
          {select("status", t("Status"), [["on", t("Enabled")], ["off", t("Disabled")]])}
          <Input className="h-9 w-full text-base sm:w-60 sm:text-sm" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder={t("Name, address, port or ID")} aria-label={t("Name, address, port or ID")} />
          {filtered && <Button size="sm" variant="ghost" onClick={() => setF(EMPTY)}>{t("Reset filter")}</Button>}
          {picked.length > 0 && <span className="ml-auto flex items-center gap-2 text-[13px]">{t("{n} selected", { n: picked.length })}<Button size="sm" variant="outline" disabled={busy} onClick={() => bulk("off")}>{t("Disable")}</Button><DeleteButton label={t("{n} selected", { n: picked.length })} busy={busy} onConfirm={() => bulk("del")} /></span>}
        </div>
        <div className="relative overflow-x-auto">
          <table className="w-full min-w-[1000px] text-[13px]">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="w-10 px-3 py-2"><input type="checkbox" aria-label={t("Select all")} checked={shown.length > 0 && picked.length === shown.length} onChange={(e) => setSel(e.target.checked ? shown.map((r) => r.id) : [])} /></th>
              <th className="w-8 py-2 font-medium">#</th><th className="px-3 py-2 font-medium">{t("Name")}</th><th className="px-3 py-2 font-medium">{t("Source")}</th><th className="px-3 py-2 font-medium">{t("Destination")}</th><th className="px-3 py-2 font-medium">{t("Service")}</th>
              <th className="px-3 py-2 font-medium">{t("Traffic")}</th><th className="px-3 py-2 font-medium">{t("Action")}</th><th className="px-3 py-2 font-medium">{t("Features")}</th><th className="px-3 py-2 font-medium">{t("Enabled")}</th><th className="px-3 py-2"><span className="sr-only">{t("Actions")}</span></th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {shown.map((r) => {
                const pos = (rules ?? []).indexOf(r); const Icon = ICON[r.action]; const x = readExtra(r), more = [...(sportsOf(r).length && (r.protocol === "TCP" || r.protocol === "UDP") ? [`${t("Source port")} ${not(x.sportInv, show(sportsOf(r)))}`] : []), ...describe(x, r.action, t)];
                return (
                  <tr key={r.id} className={`hover:bg-muted/40 ${r.enabled ? "" : "text-muted-foreground"}`}>
                    <td className="px-3 py-2.5"><input type="checkbox" aria-label={`${t("Select")} ${r.name}`} checked={sel.includes(r.id)} onChange={(e) => setSel(e.target.checked ? [...sel, r.id] : sel.filter((x) => x !== r.id))} /></td>
                    <td className="py-2.5 tabular-nums">{pos + 1}<span className="block text-xs text-muted-foreground" title={`ID ${r.id}`}>#{r.id}</span></td>
                    <td className="max-w-60 px-3 py-2.5"><span className="flex items-center gap-2.5"><span className={`flex h-6 w-6 flex-none items-center justify-center rounded text-white ${r.enabled ? TILE[r.action] : "bg-slate-400"}`}><Icon className="h-3.5 w-3.5" aria-hidden="true" /></span>
                      <span className="min-w-0"><Link href={`/firewall/rules/${r.id}`} className="block truncate font-medium underline-offset-2 hover:underline">{r.name}</Link><span className="block truncate text-xs text-muted-foreground">{r.comment || t(SCOPE[r.direction])}</span></span></span></td>
                    <td className="px-3 py-2.5">{r.direction === "Outbound" ? t("The gateway") : not(readExtra(r).inInv, zone(r.in_interface))}<span className="block text-muted-foreground" title={show(srcOf(r)).replace(/,/g, ", ")}>{host(srcOf(r), r.source_invert)}</span></td>
                    <td className="px-3 py-2.5">{r.direction === "Inbound" ? t("The gateway") : not(readExtra(r).outInv, zone(r.out_interface))}<span className="block text-muted-foreground" title={show(dstOf(r)).replace(/,/g, ", ")}>{host(dstOf(r), r.destination_invert)}</span></td>
                    <td className="min-w-32 max-w-52 px-3 py-2.5" title={what(r)}>{short(what(r))}{more.length > 0 && <span className="block text-xs text-muted-foreground">{more.join("; ")}</span>}</td><td className="whitespace-nowrap px-3 py-2.5 tabular-nums">{stats?.counters[`r${r.id}_o`] ? <span title={t("{n} packets sent, {m} received", { n: stats.counters[`r${r.id}_o`][0], m: stats.counters[`r${r.id}_r`]?.[0] ?? 0 })}>↑ {size(stats.counters[`r${r.id}_o`][1])}<span className="block text-muted-foreground">↓ {size(stats.counters[`r${r.id}_r`]?.[1])}</span></span> : <span className="text-muted-foreground">—</span>}</td>
                    <td className={`px-3 py-2.5 font-medium ${r.enabled ? TEXT[r.action] : ""}`}>{t(ACTION[r.action])}</td>
                    <td className="px-3 py-2.5"><span className="flex flex-wrap gap-1">{badge("LOG", r.log_traffic, t("Records matching packets"))}{badge("NAT", r.nat_enabled, t("Hides the source behind the address of the outgoing interface"))}{badge("IPS", ipsBlocks && r.direction === "Both" && r.action === "Allow", t("Allowed traffic goes through the IPS (only in blocking mode)"))}{badge("LIM", !!r.rate_limit || !!x.rate || !!x.conns, t("Rate limit"))}{badge(t("TIME"), !!x.time, t("Schedule"))}{badge("GW", !!r.gateway, t("Leaves through a specific gateway"))}</span></td>
                    <td className="px-3 py-2.5"><SwitchButton on={r.enabled} label={`${t("Enabled")}: ${r.name}`} disabled={busy} onClick={() => run(() => http(`/rules/${r.id}/toggle`, { method: "PUT" }))} /></td>
                    <td className="whitespace-nowrap px-3 py-2.5 text-right">
                      <button className={iconBtn} disabled={busy || pos === 0} aria-label={`${t("Move up")}: ${r.name}`} title={t("Move up")} onClick={() => run(() => http(`/rules/${r.id}/reorder`, { method: "PUT", body: JSON.stringify({ direction: "up" }) }))}><ArrowUp className="h-4 w-4" /></button>
                      <button className={iconBtn} disabled={busy || pos === (rules?.length ?? 0) - 1} aria-label={`${t("Move down")}: ${r.name}`} title={t("Move down")} onClick={() => run(() => http(`/rules/${r.id}/reorder`, { method: "PUT", body: JSON.stringify({ direction: "down" }) }))}><ArrowDown className="h-4 w-4" /></button>
                      <Link className={`${iconBtn} inline-block align-top`} href={`/firewall/rules/new?from=${r.id}`} aria-label={`${t("Clone")}: ${r.name}`} title={t("Clone")}><Copy className="h-4 w-4" /></Link>
                      <DeleteButton label={r.name} busy={busy} onConfirm={() => run(() => http(`/rules/${r.id}`, { method: "DELETE" }))} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {shown.length === 0 && <p className="px-4 py-10 text-center text-sm text-muted-foreground">{!rules ? t("Loading…") : rules.length ? t("No rule matches the search.") : t("No rules yet. Start by allowing the internal network to reach the internet.")}</p>}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-muted/40 px-4 py-2 text-xs text-muted-foreground"><p>{t("Showing {a} of {b}. {n} selected.", { a: shown.length, b: rules?.length ?? 0, n: picked.length })}</p>{zero ? <span className="flex items-center gap-2">{t("Reset the counters of all rules?")}<Button size="sm" variant="outline" disabled={busy} onClick={() => run(async () => { await resetCounters("all"); setZero(false); await reloadStats(); })}>{t("Reset now")}</Button><Button size="sm" variant="ghost" onClick={() => setZero(false)}>{t("Cancel")}</Button></span> : <Button size="sm" variant="ghost" onClick={() => setZero(true)}><RotateCcw className="mr-2 h-3.5 w-3.5" />{t("Reset all counters")}</Button>}</div>
      </Card>

      {(stats?.ext_rules ?? []).filter((x) => x.chain !== "nat").length > 0 && (
        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/25 px-4 py-3">
            <div>
              <h2 className="text-sm font-semibold">Regras automáticas de serviços</h2>
              <p className="text-xs text-muted-foreground">Geradas e aplicadas automaticamente pelo GateKeeper nas cadeias gk_ext_in e gk_ext_fwd (WireGuard/VPN, DNS, IPFIX, Espelho).</p>
            </div>
            <span className="rounded-full border border-border bg-card px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-muted-foreground">
              {(stats?.ext_rules ?? []).filter((x) => x.chain !== "nat").length} regras ativas
            </span>
          </div>
          <div className="relative overflow-x-auto">
            <table className="w-full min-w-[820px] text-[13px]">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <th className="px-4 py-2 font-medium">Serviço</th>
                  <th className="px-3 py-2 font-medium">Regra</th>
                  <th className="px-3 py-2 font-medium">Escopo</th>
                  <th className="px-3 py-2 font-medium">Origem</th>
                  <th className="px-3 py-2 font-medium">Destino / Serviço</th>
                  <th className="px-3 py-2 font-medium">Tráfego</th>
                  <th className="px-4 py-2 text-right font-medium">Ação</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/80">
                {(stats?.ext_rules ?? []).filter((x) => x.chain !== "nat").map((x, idx) => (
                  <tr key={`${x.source}-${x.chain}-${idx}`} className="transition-colors hover:bg-muted/40">
                    <td className="px-4 py-2.5">
                      <Link href={SRC_HREF[x.source] ?? "/network/interfaces"} className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold hover:underline ${SRC_BADGE[x.source] ?? SRC_BADGE.system}`}>
                        {SRC_NAME[x.source] ?? x.source}
                      </Link>
                    </td>
                    <td className="px-3 py-2.5 font-medium">{x.label}</td>
                    <td className="px-3 py-2.5 text-xs text-muted-foreground">{x.chain === "input" ? "Entrada (Gateway)" : "Encaminhamento"}</td>
                    <td className="px-3 py-2.5"><span className="font-mono text-xs">{x.in_if}</span>{x.src !== "Qualquer" && <span className="block text-xs text-muted-foreground">{x.src}</span>}</td>
                    <td className="px-3 py-2.5"><span className="font-mono text-xs">{x.out_if}</span><span className="block text-xs text-muted-foreground">{x.service}{x.dst && x.dst !== "Qualquer" && x.dst !== "Gateway" ? ` → ${x.dst}` : ""}</span></td>
                    <td className="whitespace-nowrap px-3 py-2.5 tabular-nums text-xs">
                      {x.packets > 0 || x.bytes > 0 ? <>{x.packets.toLocaleString()} pkt<span className="block text-muted-foreground">{size(x.bytes)}</span></> : <span className="text-muted-foreground">0 pkt</span>}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <span className={`font-medium ${x.action === "deny" ? "text-rose-600 dark:text-rose-400" : "text-emerald-700 dark:text-emerald-400"}`}>
                        {x.action === "deny" ? t("Deny") : t("Allow")}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
