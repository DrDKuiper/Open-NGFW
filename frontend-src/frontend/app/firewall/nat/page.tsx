"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Plus } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, DeleteButton, PageHeader, SwitchButton, fieldClass } from "@/components/crud";
import PolicyBar from "@/components/PolicyBar";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { Nat, Rule, Zone, loadRules, loadZones, show, srcOf } from "@/lib/policy";
import { readExtra } from "@/lib/rule-extra";
import { natTag, useStats } from "@/lib/stats";
import { specName } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

const TYPE: Record<Nat["nat_type"], string> = { DNAT: "Destination (DNAT)", SNAT: "Source (SNAT)", OneToOne: "One-to-one" };

export default function NatPage() {
  const { t, locale } = useI18n();
  const [rows, setRows] = useState<Nat[] | null>(null);
  const [linked, setLinked] = useState<Rule[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const { stats } = useStats();
  const [type, setType] = useState("");
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const load = useCallback(async () => { try { setRows(await http<Nat[]>("/nat")); setError(""); } catch (e) { setError(errText(e)); setRows((r) => r ?? []); } }, []);
  useEffect(() => { load(); loadZones().then(setZones).catch(() => {}); loadRules().then((r) => setLinked(r.filter((x) => x.nat_enabled && x.action === "Allow"))).catch(() => {}); }, [load]);
  const run = async (fn: () => Promise<unknown>) => { setBusy(true); try { await fn(); await load(); } catch (e) { setError(errText(e)); } finally { setBusy(false); } };
  const zone = (i: string | null) => specName(i, zones, t("Any interface"));
  const host = (s: string | null) => (!s || /^(any|\*|0\.0\.0\.0\/0)$/i.test(s) ? t("Any host") : s);
  const port = (spec: string | null, n: number | null) => spec || (n ? String(n) : "");
  const shown = useMemo(() => (rows ?? []).filter((r) => (!type || r.nat_type === type) && (!status || (status === "on") === r.enabled) && (!q.trim() || `${r.comment ?? ""} ${real(r).original_ip} ${r.translated_ip} ${real(r).source_ip ?? ""} ${port(real(r).original_port_spec, r.original_port)}`.toLowerCase().includes(q.trim().toLowerCase()))), [rows, type, status, q]);
  const lines = (pairs: [string, string][]) => (
    <dl className="space-y-0.5">
      {pairs.map(([k, v]) => (
        <div key={k} className="flex items-baseline gap-1.5">
          <dt className="flex-none text-muted-foreground">{t(k)}:</dt>
          <dd className="min-w-0 break-all" title={v}>
            {v.includes("@") ? (
              <span className="inline-flex flex-wrap gap-1">
                {v.split(",").map((tok) => tok.trim()).filter(Boolean).map((tok) => (
                  <span key={tok} className={tok.startsWith("@") ? "rounded-md border border-primary/25 bg-primary/10 px-1.5 py-0.5 text-[11px] font-medium text-primary" : ""}>{tok}</span>
                ))}
              </span>
            ) : v}
          </dd>
        </div>
      ))}
    </dl>
  );
  const shortPorts = (raw: string) => {
    const parts = raw.split(",").map((x) => x.trim()).filter(Boolean);
    return parts.length > 6 ? `${parts.slice(0, 4).join(", ")} +${parts.length - 4}` : parts.join(", ");
  };
  const orig = t("Original");
  // com vários itens ou listas, o campo do backend tem só um marcador: mostra o que foi escolhido
  const real = (r: Nat): Nat => { const x = readExtra({ schedule: r.category as string | null }), join = (v: string[]) => show(v).replace(/,/g, ", "); return { ...r, source_ip: x.src && r.nat_type === "DNAT" ? join(x.src) : r.source_ip, original_ip: r.nat_type === "SNAT" && x.src ? join(x.src) : x.dst ? join(x.dst) : r.original_ip, original_port_spec: x.dport ? join(x.dport) : r.original_port_spec }; };
  const view = (row: Nat): [[string, string][], [string, string][], string] => {
    const r = real(row);
    const svc = port(r.original_port_spec, r.original_port), to = port(r.translated_port_spec, r.translated_port);
    const service = svc ? `${r.protocol} ${shortPorts(svc)}` : t("Any service");
    if (r.nat_type === "DNAT") return [[["Source", host(r.source_ip)], ["Service", service], ["Destination", host(r.original_ip)]], [["Source", orig], ["Service", to || orig], ["Destination", r.translated_ip]], zone(r.interface)];
    if (r.nat_type === "SNAT") return [[["Source", host(r.original_ip)], ["Service", t("Any service")], ["Destination", t("Any host")]], [["Source", r.translated_ip === "0.0.0.0/0" ? t("Address of the outgoing interface") : r.translated_ip], ["Service", orig], ["Destination", orig]], t("Any interface")];
    return [[["External", r.original_ip]], [["Internal", r.translated_ip]], t("Any interface")];
  };

  return (
    <div className="space-y-4">
      <PageHeader title={t("NAT rules")} subtitle={t("Publish internal servers (destination) or change the source address of what leaves.")}><Button size="sm" asChild><Link href="/firewall/nat/new"><Plus className="mr-2 h-3.5 w-3.5" />{t("Add NAT rule")}</Link></Button></PageHeader>
      <PolicyBar />
      <Alerts error={error} />
      <Card>
        <div className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/40 p-2.5">
          <select className={`${fieldClass} !w-auto`} aria-label={t("NAT type")} value={type} onChange={(e) => setType(e.target.value)}><option value="">{t("NAT type")}</option>{Object.entries(TYPE).map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}</select>
          <select className={`${fieldClass} !w-auto`} aria-label={t("Status")} value={status} onChange={(e) => setStatus(e.target.value)}><option value="">{t("Status")}</option><option value="on">{t("Enabled")}</option><option value="off">{t("Disabled")}</option></select>
          <Input className="h-9 w-full text-base sm:w-60 sm:text-sm" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Name, address or port")} aria-label={t("Name, address or port")} />
          {(type || status || q) && <Button size="sm" variant="ghost" onClick={() => { setType(""); setStatus(""); setQ(""); }}>{t("Reset filter")}</Button>}
        </div>
        <div className="relative overflow-x-auto">
          <table className="w-full min-w-[960px] text-[13px]">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="w-10 px-4 py-2 font-medium">#</th><th className="px-3 py-2 font-medium">{t("Name")}</th><th className="px-3 py-2 font-medium">{t("Original")}</th><th className="px-3 py-2 font-medium">{t("Translated")}</th><th className="px-3 py-2 font-medium">{t("Incoming interface")}</th><th className="px-3 py-2 font-medium">{t("Uses")}</th><th className="px-3 py-2 font-medium">{t("Enabled")}</th><th className="px-3 py-2"><span className="sr-only">{t("Actions")}</span></th></tr></thead>
            <tbody className="divide-y divide-border">
              {shown.map((r) => { const [a, b, i] = view(r); return (
                <tr key={r.id} className={`align-top ${r.enabled ? "" : "text-muted-foreground"}`}><td className="px-4 py-3 tabular-nums text-muted-foreground">{(rows ?? []).indexOf(r) + 1}</td>
                  <td className="px-3 py-3"><Link href={`/firewall/nat/${encodeURIComponent(r.id)}`} className="font-medium underline-offset-2 hover:underline">{r.comment || t(TYPE[r.nat_type])}</Link><span className="block text-xs text-muted-foreground">{t(TYPE[r.nat_type])}</span></td>
                  <td className="bg-blue-600/[0.06] px-3 py-3">{lines(a)}</td><td className="bg-blue-600/[0.03] px-3 py-3">{lines(b)}</td><td className="px-3 py-3">{i}</td><td className="px-3 py-3 tabular-nums">{stats?.counters[natTag(r.id)]?.[0].toLocaleString(locale) ?? "—"}</td>
                  <td className="px-3 py-3"><SwitchButton on={r.enabled} label={`${t("Enabled")}: ${r.comment || r.original_ip}`} disabled={busy} onClick={() => run(() => http(`/nat/${encodeURIComponent(r.id)}`, { method: "PUT", body: JSON.stringify({ ...r, enabled: !r.enabled }) }))} /></td>
                  <td className="px-3 py-3 text-right"><DeleteButton label={r.comment || r.original_ip} busy={busy} onConfirm={() => run(() => http(`/nat/${encodeURIComponent(r.id)}`, { method: "DELETE" }))} /></td></tr>); })}
              {!type && !q && status !== "off" && linked.filter((r) => r.enabled).map((r) => (
                <tr key={`l${r.id}`} className="align-top"><td className="px-4 py-3 text-muted-foreground">—</td><td className="px-3 py-3"><Link href={`/firewall/rules/${r.id}`} className="font-medium underline-offset-2 hover:underline">{r.name}</Link><span className="block text-xs text-muted-foreground">{t("From firewall rule #{id}", { id: r.id })}</span></td>
                  <td className="bg-blue-600/[0.06] px-3 py-3">{lines([["Source", `${r.source_invert ? `${t("except")} ` : ""}${host(show(srcOf(r)).replace(/,/g, ", "))}`], ["Outgoing", zone(r.out_interface)]])}</td><td className="bg-blue-600/[0.03] px-3 py-3">{lines([["Source", t("Address of the outgoing interface")]])}</td><td className="px-3 py-3">{zone(r.in_interface)}</td><td className="px-3 py-3 text-muted-foreground">—</td><td className="px-3 py-3 text-muted-foreground">{t("with the rule")}</td><td /></tr>
              ))}
              {!type && !q && status !== "off" && (stats?.ext_rules ?? []).filter((x) => x.chain === "nat").map((x, idx) => (
                <tr key={`ext-${idx}`} className="align-top">
                  <td className="px-4 py-3 text-muted-foreground">—</td>
                  <td className="px-3 py-3"><Link href="/vpn" className="font-medium underline-offset-2 hover:underline">{x.label}</Link><span className="block text-xs text-muted-foreground">Automática · tabela ip gk_vpn</span></td>
                  <td className="bg-blue-600/[0.06] px-3 py-3">{lines([["Source", x.src], ["Outgoing", x.out_if]])}</td>
                  <td className="bg-blue-600/[0.03] px-3 py-3">{lines([["Source", t("Address of the outgoing interface")]])}</td>
                  <td className="px-3 py-3">Túnel VPN</td>
                  <td className="px-3 py-3 tabular-nums">{x.packets.toLocaleString(locale)}</td>
                  <td className="px-3 py-3 text-xs font-medium text-emerald-700 dark:text-emerald-400">Ativa</td>
                  <td />
                </tr>
              ))}
            </tbody>
          </table>
          {shown.length === 0 && !linked.some((r) => r.enabled) && <p className="px-4 py-10 text-center text-sm text-muted-foreground">{!rows ? t("Loading…") : rows.length ? t("No rule matches the search.") : t("No NAT rules. To give the internal network internet access, turn on NAT in the firewall rule itself.")}</p>}
        </div>
      </Card>
    </div>
  );
}
