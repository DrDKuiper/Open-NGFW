"use client";

import { useState } from "react";
import { Radar } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/crud";
import CrudSection from "@/components/CrudSection";
import { useZones } from "@/lib/zones";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

type Vlan = { id: number | null; vlan_id: number; name: string; parent_interface: string; subnet_cidr: string | null; ip_address: string | null; description: string | null; operstate: string; host_count: number; source: string };

// Inventário de VLANs usado pela descoberta de rede. Cadastrar não cria subinterface no gateway.
export default function VlanPage() {
  const { t } = useI18n();
  const { name } = useZones();
  const [msg, setMsg] = useState("");
  const discover = async (r: Vlan, reload: () => Promise<void>) => {
    setMsg("");
    try { await http(`/network/vlans/${r.id}/discover`, { method: "POST" }); setMsg(t("Discovery of {net} started. Hosts appear as they are found.", { net: r.subnet_cidr ?? "" })); setTimeout(reload, 15000); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
  };
  return (
    <div className="space-y-6">
      <PageHeader title={t("VLAN")} subtitle={t("VLANs of the network and how many hosts were found in each one.")} />
      {msg && <p role="status" className="rounded-lg border border-border bg-muted px-4 py-3 text-sm">{msg}</p>}
      <CrudSection<Vlan>
        title="VLANs" endpoint="/network/vlans" createLabel="New VLAN" emptyText="No VLANs registered."
        note={t("Saving a VLAN with a network (CIDR) starts an active scan of that network from this gateway (ARP and TCP probes). Other security tools may report it. The VLAN is only recorded: no sub-interface is created on the gateway.")}
        columns={[
          { label: "ID", render: (r) => <span className="font-medium tabular-nums">{r.vlan_id}</span> },
          { label: "Name", render: (r) => r.name },
          { label: "Interface", render: (r) => name(r.parent_interface) },
          { label: "Network", render: (r) => <span className="font-mono text-xs">{r.subnet_cidr || "—"}</span> },
          { label: "Hosts", render: (r) => <span className="tabular-nums">{r.host_count}</span> },
          { label: "State", render: (r) => (r.source === "kernel" ? r.operstate : t("recorded")) },
        ]}
        fields={[
          { key: "vlan_id", label: "VLAN ID", type: "number", placeholder: "20", required: true, half: true },
          { key: "name", label: "Name", placeholder: "saude", required: true, half: true },
          { key: "parent_interface", label: "Parent interface", type: "iface", required: true, half: true },
          { key: "subnet_cidr", label: "Network (CIDR)", placeholder: "10.0.6.0/24", half: true, help: "Starts a scan of this network." },
          { key: "description", label: "Description" },
        ]}
        rowActions={(r, reload) => r.id != null && r.subnet_cidr ? <Button size="sm" variant="outline" onClick={() => discover(r, reload)}><Radar className="mr-1.5 h-3.5 w-3.5" />{t("Discover")}</Button> : null}
      />
    </div>
  );
}
