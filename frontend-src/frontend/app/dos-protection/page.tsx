"use client";

import { PageHeader, SwitchButton } from "@/components/crud";
import { FirewallNote } from "@/components/PolicyBar";
import CrudSection from "@/components/CrudSection";
import { useZones } from "@/lib/zones";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

type Dos = { id: number; name: string; interface_name: string; protocol: string; attack_type: string; threshold_pps: number; burst_packets: number; action: string; enabled: boolean; comment: string | null };
const ATTACK: Record<string, string> = { syn_flood: "TCP SYN flood", udp_flood: "UDP flood", icmp_flood: "ICMP flood", port_scan: "Port scan" };

export default function DosPage() {
  const { t } = useI18n();
  const { name } = useZones();
  return (
    <div className="space-y-6">
      <PageHeader title={t("DoS / DDoS Protection")} subtitle={t("Packet-rate limits per attack type.")} />
      <FirewallNote />
      <CrudSection<Dos>
        title="Policies" endpoint="/security/dos-policies" createLabel="New policy" emptyText="No DoS policies."
        note={t("The limit counts for each source address, not for the network as a whole.")}
        columns={[
          { label: "Name", render: (r) => <span className="font-medium">{r.name}</span> },
          { label: "Attack", render: (r) => t(ATTACK[r.attack_type] ?? r.attack_type) },
          { label: "Interface", render: (r) => (r.interface_name === "any" ? t("any") : name(r.interface_name)) },
          { label: "Limit", render: (r) => <span className="tabular-nums">{r.threshold_pps} {t("pkt/s")} · {t("burst")} {r.burst_packets}</span> },
          { label: "Action", render: (r) => t(r.action) },
          { label: "Comment", render: (r) => <span className="text-muted-foreground">{r.comment || "—"}</span> },
        ]}
        fields={[
          { key: "name", label: "Name", placeholder: "WAN_SYN", required: true },
          { key: "attack_type", label: "Attack", type: "select", initial: "syn_flood", half: true, options: Object.entries(ATTACK).map(([value, label]) => ({ value, label })) },
          { key: "interface_name", label: "Interface", type: "iface", anyLabel: "any", half: true },
          { key: "threshold_pps", label: "Limit (packets/s)", type: "number", initial: "250", half: true },
          { key: "burst_packets", label: "Burst (packets)", type: "number", initial: "500", half: true },
          { key: "action", label: "Action", type: "select", initial: "drop", options: [{ value: "drop", label: "drop" }, { value: "reject", label: "reject" }] },
          { key: "comment", label: "Comment" },
        ]}
        rowActions={(r, reload) => <SwitchButton on={r.enabled} label={r.name} onClick={async () => { await http(`/security/dos-policies/${r.id}/toggle`, { method: "PUT" }); await reload(); }} />}
      />
    </div>
  );
}
