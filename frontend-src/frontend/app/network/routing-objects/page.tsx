"use client";

import { useCallback, useEffect, useState } from "react";
import { Plus } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, DeleteButton, PageHeader, fieldClass } from "@/components/crud";
import { useApply } from "@/components/ApplyNote";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { Zone, loadZones } from "@/lib/policy";
import { useStats } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

type Gw = { id: number; name: string; interface_name: string; gateway_ip: string; monitor_ip: string | null; weight: number; priority: number; disabled: boolean };
type Live = { gateway: string; interface: string; is_default: boolean; status: string; rtt_ms: number | null; loss_pct: number | null };
type SlaCfg = { enabled: boolean; max_rtt_ms: number; max_jitter_ms: number; max_loss_pct: number };
const EMPTY = { name: "", interface_name: "", gateway_ip: "", monitor_ip: "", priority: "1", weight: "1" };

// Links de internet: o gk-ngfw-agent mede cada um (RTT, jitter e perda) e troca a rota padrão por queda ou SLA.
export default function GatewaysPage() {
  const { t, locale } = useI18n();
  const [rows, setRows] = useState<Gw[] | null>(null);
  const [live, setLive] = useState<Live[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [sla, setSla] = useState<SlaCfg | null>(null);
  const [slaNote, setSlaNote] = useState("");
  const [error, setError] = useState("");
  const [open, setOpen] = useState(false);
  const [f, setF] = useState(EMPTY);
  const { stats } = useStats();
  const { busy, note, apply } = useApply("route-apply");
  const load = useCallback(async () => { try { setRows(await http<Gw[]>("/network/gateways-config")); setLive(await http<Live[]>("/network/gateways").catch(() => [])); setError(""); } catch (e) { setError(errText(e)); setRows((r) => r ?? []); } }, []);
  useEffect(() => { load(); loadZones().then(setZones).catch(() => {}); fetch("/intel/sdwan", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then(setSla).catch(() => {}); const i = setInterval(load, 15_000); return () => clearInterval(i); }, [load]);
  const saveSla = async () => {
    if (!sla) return;
    setSlaNote("");
    try {
      const r = await fetch("/intel/sdwan", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(sla) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      setSla(await r.json());
      setSlaNote("SLA salvo — aplicado automaticamente pelo agente em até 10 s.");
    } catch (e) { setError(errText(e)); }
  };
  const name = (d: string) => { const z = zones.find((x) => x.iface === d); return z ? `${z.zone} · ${z.alias}` : d; };
  const add = async () => {
    let made: number | null = null;
    const ok = await apply(async () => { made = (await http<{ id: number }>("/network/gateways-config", { method: "POST", body: JSON.stringify({ name: f.name.trim(), interface_name: f.interface_name || zones[0]?.iface, gateway_ip: f.gateway_ip.trim(), monitor_ip: f.monitor_ip.trim() || null, priority: Number(f.priority) || 1, weight: Number(f.weight) || 1, is_default: false }) })).id; });
    if (ok) { setOpen(false); setF(EMPTY); } else if (made !== null) await http(`/network/gateways-config/${made}`, { method: "DELETE" }).catch(() => {});
    await load();
  };
  const up = (rows ?? []).filter((r) => !r.disabled && stats?.links[r.name]?.ok !== false);
  const best = Math.min(...up.map((r) => r.priority));
  const th = "px-3 py-2 font-medium first:pl-4", td = "px-3 py-2.5 first:pl-4";
  const inp = (k: keyof typeof EMPTY, label: string, ph: string, help?: string) => <label className="grid content-start gap-1 text-[13px]">{t(label)}<Input className="text-base sm:text-sm" placeholder={ph} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />{help && <span className="text-xs text-muted-foreground">{t(help)}</span>}</label>;

  return (
    <div className="space-y-5">
      <PageHeader title={t("Gateways and failover")} subtitle={t("With two or more internet links, the gateway uses the one with the best priority and switches by itself when it goes down.")}><Button size="sm" aria-expanded={open} onClick={() => setOpen(!open)}><Plus className="mr-2 h-3.5 w-3.5" />{t("Add link")}</Button></PageHeader>
      <Alerts error={error} />
      {open && <Card className="p-4"><form className="space-y-3" onSubmit={(e) => { e.preventDefault(); add(); }}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{inp("name", "Name", "Fibra-principal")}
          <label className="grid content-start gap-1 text-[13px]">{t("Interface")}<select className={`${fieldClass} !h-10`} value={f.interface_name || zones[0]?.iface || ""} onChange={(e) => setF({ ...f, interface_name: e.target.value })}>{zones.map((z) => <option key={z.iface} value={z.iface}>{z.zone} · {z.alias} ({z.iface})</option>)}</select></label>
          {inp("gateway_ip", "Gateway IP", "198.51.100.1")}{inp("monitor_ip", "Address to monitor", "1.1.1.1", "Pinged to know if the link reaches the internet. Empty checks only the gateway.")}{inp("priority", "Priority", "1", "1 is the preferred link. Equal numbers share the traffic.")}{inp("weight", "Weight", "1", "Share of the traffic between links of the same priority.")}</div>
        <div className="flex gap-2"><Button type="submit" disabled={busy || !f.name.trim() || !f.gateway_ip.trim()}>{t("Save and apply")}</Button><Button type="button" variant="ghost" onClick={() => setOpen(false)}>{t("Cancel")}</Button></div>
      </form></Card>}
      {note}
      <Card className="relative overflow-x-auto"><table className="w-full min-w-[820px] text-sm">
        <thead><tr className="border-b border-border bg-muted/50 text-left text-xs text-muted-foreground"><th className={th}>{t("Name")}</th><th className={th}>{t("Interface")}</th><th className={th}>Gateway</th><th className={th}>{t("Priority")}</th><th className={th}>{t("Status")}</th><th className={th}>{t("Latency")}</th><th className={th}>{t("Jitter")}</th><th className={th}>{t("Loss")}</th><th className={th}><span className="sr-only">{t("Actions")}</span></th></tr></thead>
        <tbody className="divide-y divide-border">{rows?.map((r) => { const h = stats?.links[r.name]; const using = h?.ok !== false && !h?.degraded && r.priority === best; return <tr key={r.id}><td className={`${td} font-medium`}>{r.name}</td><td className={td}>{name(r.interface_name)}</td><td className={`${td} tabular-nums`}>{r.gateway_ip}{r.monitor_ip && <span className="block text-xs text-muted-foreground">{t("monitors {ip}", { ip: r.monitor_ip })}</span>}</td><td className={`${td} tabular-nums`}>{r.priority}{r.weight > 1 ? ` (${t("weight {n}", { n: r.weight })})` : ""}</td><td className={td}><span className="flex items-center gap-1.5"><span className={`h-2 w-2 rounded-full ${!h ? "bg-slate-400" : !h.ok ? "bg-rose-500" : h.degraded ? "bg-amber-500" : "bg-emerald-500"}`} aria-hidden="true" />{!h ? t("Measuring…") : !h.ok ? t("Down since {when}", { when: new Date(h.since * 1000).toLocaleString(locale) }) : h.degraded ? t("SLA degraded") : using ? t("In use") : t("Standby")}</span></td><td className={`${td} tabular-nums`}>{h?.rtt != null ? `${h.rtt.toFixed(1)} ms` : "—"}</td><td className={`${td} tabular-nums`}>{h?.jitter != null ? `${h.jitter.toFixed(1)} ms` : "—"}</td><td className={`${td} tabular-nums`}>{h?.loss != null ? `${h.loss.toFixed(0)}%` : "—"}</td><td className={`${td} text-right`}><DeleteButton label={r.name} busy={busy} onConfirm={async () => { await apply(() => http(`/network/gateways-config/${r.id}`, { method: "DELETE" })); await load(); }} /></td></tr>; })}
          {rows?.length === 0 && live.map((g) => <tr key={g.gateway}><td className={`${td} text-muted-foreground`}>{t("Default route of the interface")}</td><td className={td}>{name(g.interface)}</td><td className={`${td} tabular-nums`}>{g.gateway}</td><td className={td}>—</td><td className={td}><span className="flex items-center gap-1.5"><span className={`h-2 w-2 rounded-full ${g.status === "Online" ? "bg-emerald-500" : "bg-rose-500"}`} aria-hidden="true" />{t(g.status)}</span></td><td className={`${td} tabular-nums`}>{g.rtt_ms != null ? `${g.rtt_ms.toFixed(1)} ms` : "—"}</td><td className={`${td} tabular-nums`}>—</td><td className={`${td} tabular-nums`}>{g.loss_pct != null ? `${g.loss_pct}%` : "—"}</td><td /></tr>)}</tbody>
      </table></Card>
      {sla && (
        <Card className="p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">SD-WAN SLA (failover por qualidade)</h2>
              <p className="text-xs text-muted-foreground">Quando ativo, links acima dos limiares ficam como degradados e cedem prioridade a links saudáveis.</p>
            </div>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={sla.enabled} onChange={(e) => setSla({ ...sla, enabled: e.target.checked })} />Ativar SLA</label>
          </div>
          <div className="flex flex-wrap items-end gap-3 text-[13px]">
            <label className="grid gap-1">Latência máx. (ms)<Input className="h-9 w-28" inputMode="numeric" value={sla.max_rtt_ms} onChange={(e) => setSla({ ...sla, max_rtt_ms: Number(e.target.value.replace(/\D/g, "")) || 150 })} /></label>
            <label className="grid gap-1">Jitter máx. (ms)<Input className="h-9 w-28" inputMode="numeric" value={sla.max_jitter_ms} onChange={(e) => setSla({ ...sla, max_jitter_ms: Number(e.target.value.replace(/\D/g, "")) || 40 })} /></label>
            <label className="grid gap-1">Perda máx. (%)<Input className="h-9 w-28" inputMode="numeric" value={sla.max_loss_pct} onChange={(e) => setSla({ ...sla, max_loss_pct: Number(e.target.value.replace(/\D/g, "")) || 10 })} /></label>
            <Button size="sm" onClick={saveSla}>Salvar SLA</Button>
            {slaNote && <span className="text-xs text-emerald-700 dark:text-emerald-300">{slaNote}</span>}
          </div>
        </Card>
      )}
      {rows?.length === 0 && <p className="text-[13px] text-muted-foreground">{t("There is one internet link, set on the WAN interface. Add the links here when there is a second one, so that one covers the other.")}</p>}
    </div>
  );
}
