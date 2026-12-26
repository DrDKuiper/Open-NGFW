"use client";

import { useCallback, useEffect, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { FormRow, FormSection } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { Alerts, PageHeader, SwitchButton, fieldClass } from "@/components/crud";
import { FirewallNote } from "@/components/PolicyBar";
import CrudSection from "@/components/CrudSection";
import { http } from "@/lib/http";
import { Zone, loadZones } from "@/lib/policy";
import { useI18n } from "@/lib/i18n";

type Shaper = { id: number; name: string; interface_name: string; direction: string; bandwidth_mbps: number; burst_kb: number; priority: number; target_cidr: string | null; protocol: string | null; dscp: string | null; enabled: boolean; comment: string | null };
type QosRule = { iface: string; bandwidth_mbps: number; overhead: "ethernet" | "pppoe-ptm" | "none"; diffserv: "diffserv4" | "besteffort"; nat: boolean };
type QosCfg = { enabled: boolean; mode: "cake" | "fq_codel"; rules: QosRule[] };
type QosState = { enabled: boolean; mode: string; interfaces: string[]; stats: Record<string, { kind: string; bytes: number; packets: number; drops: number; overlimits: number }> } | null;
const DIR: Record<string, string> = { both: "Both directions", in: "Download", out: "Upload" };

export default function ShapingPage() {
  const { t, locale } = useI18n();
  const [zones, setZones] = useState<Zone[]>([]);
  const [qos, setQos] = useState<QosCfg | null>(null);
  const [qosState, setQosState] = useState<QosState>(null);
  const [err, setErr] = useState("");
  const apply = useApply("qos-apply");

  const loadQos = useCallback(async () => {
    try {
      const [z, q] = await Promise.all([
        loadZones().catch(() => []),
        fetch("/intel/qos", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)),
      ]);
      setZones(z);
      if (q) { setQos(q.settings); setQosState(q.state); }
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
  }, []);
  useEffect(() => { loadQos(); }, [loadQos]);

  const setRule = (iface: string, patch: Partial<QosRule> | null) => {
    if (!qos) return;
    const rest = qos.rules.filter((r) => r.iface !== iface);
    if (patch === null) setQos({ ...qos, rules: rest });
    else {
      const cur = qos.rules.find((r) => r.iface === iface) ?? { iface, bandwidth_mbps: 100, overhead: "ethernet" as const, diffserv: "diffserv4" as const, nat: true };
      setQos({ ...qos, rules: [...rest, { ...cur, ...patch }] });
    }
  };
  const saveQos = async () => {
    if (!qos) return;
    let saved: QosCfg | null = null;
    await apply.apply(async () => { saved = await putJson("/intel/qos", qos); });
    if (saved) setQos(saved);
    await loadQos();
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("Traffic Shaping")} subtitle={t("Bandwidth limits and priority (QoS) per network, protocol or DSCP mark.")} />
      <Alerts error={err} />
      {apply.note}

      {qos && (
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">QoS anti-bufferbloat (CAKE / FQ-CoDel)</CardTitle></CardHeader>
          <FormSection title="Filas reais no kernel (tc)">
            <FormRow label="Ativar QoS real" hint="Aplica filas inteligentes (CAKE/FQ-CoDel) nas placas selecionadas, priorizando VoIP/interativo e evitando engasgos sob carga.">
              <SwitchButton on={qos.enabled} label="Ativar QoS real" onClick={() => setQos({ ...qos, enabled: !qos.enabled })} />
            </FormRow>
            <FormRow label="Algoritmo">
              <select className={`${fieldClass} !w-52`} value={qos.mode} onChange={(e) => setQos({ ...qos, mode: e.target.value === "fq_codel" ? "fq_codel" : "cake" })}>
                <option value="cake">CAKE (recomendado)</option>
                <option value="fq_codel">FQ-CoDel</option>
              </select>
            </FormRow>
          </FormSection>
          <CardContent className="space-y-3 border-t border-border pt-4">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px] text-sm">
                <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <th className="py-2 pr-3 font-medium">Interface</th><th className="py-2 pr-3 font-medium">Ativa</th>
                  <th className="py-2 pr-3 font-medium">Banda (Mbit/s)</th><th className="py-2 pr-3 font-medium">Overhead</th>
                  <th className="py-2 pr-3 font-medium">DiffServ</th><th className="py-2 font-medium">Estatísticas ao vivo</th>
                </tr></thead>
                <tbody className="divide-y divide-border">
                  {zones.filter((z) => !z.soft).map((z) => {
                    const r = qos.rules.find((x) => x.iface === z.iface);
                    const st = qosState?.stats?.[z.iface];
                    return (
                      <tr key={z.iface}>
                        <td className="py-2.5 pr-3 font-medium">{z.zone} · {z.alias} <span className="text-xs text-muted-foreground">({z.iface})</span></td>
                        <td className="py-2.5 pr-3"><input type="checkbox" checked={!!r} onChange={(e) => setRule(z.iface, e.target.checked ? {} : null)} aria-label={`Ativar QoS em ${z.iface}`} /></td>
                        <td className="py-2.5 pr-3"><Input className="h-8 w-24" inputMode="numeric" disabled={!r} value={r?.bandwidth_mbps ?? 100} onChange={(e) => setRule(z.iface, { bandwidth_mbps: Number(e.target.value.replace(/\D/g, "")) || 1 })} /></td>
                        <td className="py-2.5 pr-3"><select className={`${fieldClass} !h-8 !w-32`} disabled={!r || qos.mode === "fq_codel"} value={r?.overhead ?? "ethernet"} onChange={(e) => setRule(z.iface, { overhead: e.target.value as QosRule["overhead"] })}><option value="ethernet">Ethernet</option><option value="pppoe-ptm">PPPoE/PTM</option><option value="none">Nenhum</option></select></td>
                        <td className="py-2.5 pr-3"><select className={`${fieldClass} !h-8 !w-32`} disabled={!r || qos.mode === "fq_codel"} value={r?.diffserv ?? "diffserv4"} onChange={(e) => setRule(z.iface, { diffserv: e.target.value as QosRule["diffserv"] })}><option value="diffserv4">diffserv4</option><option value="besteffort">besteffort</option></select></td>
                        <td className="py-2.5 text-xs tabular-nums text-muted-foreground">{st ? `${st.kind} · ${st.packets.toLocaleString(locale)} pkt · ${st.drops} drops` : "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Button onClick={saveQos} disabled={apply.busy}>Salvar e aplicar QoS real</Button>
          </CardContent>
        </Card>
      )}

      <FirewallNote />
      <CrudSection<Shaper>
        title="QoS policies" endpoint="/protect/shaper" createLabel="New policy" emptyText="No QoS policies."
        note={t("What exceeds the limit is dropped, adding up all machines.")}
        columns={[
          { label: "Name", render: (r) => <span className="font-medium">{r.name}</span> },
          { label: "Traffic", render: (r) => [r.target_cidr, r.protocol?.toUpperCase()].filter(Boolean).join(" · ") || t("all") },
          { label: "Direction", render: (r) => t(DIR[r.direction] ?? r.direction) },
          { label: "Bandwidth", render: (r) => <span className="tabular-nums">{r.bandwidth_mbps} Mbit/s</span> },
          { label: "Comment", render: (r) => <span className="text-muted-foreground">{r.comment || "—"}</span> },
        ]}
        fields={[
          { key: "name", label: "Name", placeholder: "VoIP", required: true },
          { key: "bandwidth_mbps", label: "Bandwidth (Mbit/s)", type: "number", required: true, half: true, initial: "10" },
          { key: "direction", label: "Direction", type: "select", initial: "both", half: true, options: Object.entries(DIR).map(([value, label]) => ({ value, label })) },
          { key: "interface_name", label: "Interface", type: "iface", anyLabel: "any", half: true },
          { key: "target_cidr", label: "Network (CIDR)", placeholder: "10.0.6.0/24", half: true },
          { key: "protocol", label: "Protocol", type: "select", initial: "", half: true, options: [{ value: "", label: "any" }, { value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }] },
          { key: "burst_kb", label: "Burst (KB)", type: "number", half: true, initial: "128" },
          { key: "comment", label: "Comment" },
        ]}
        rowActions={(r, reload) => <SwitchButton on={r.enabled} label={r.name} onClick={async () => { await http(`/protect/shaper/${r.id}/toggle`, { method: "PUT" }); await reload(); }} />}
      />
    </div>
  );
}
