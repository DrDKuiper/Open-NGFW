"use client";

import { PageHeader } from "@/components/crud";
import CrudSection from "@/components/CrudSection";
import { useZones } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

type Scope = { id: number; interface_name: string; subnet_cidr: string; range_start: string; range_end: string; gateway: string | null; dns_servers: string | null; lease_time_sec: number; enabled: boolean };
type Lease = { id: number; mac_address: string; ip_address: string; hostname: string | null; vlan_id: number | null; comment: string | null };

// Escopos e reservas de DHCP. Ficam salvos no Open-NGFW; o servidor DHCP só é ligado quando o gateway tiver a placa LAN,
// para nunca responder DHCP na rede de gerência (seria um DHCP clandestino na rede de produção).
export default function DhcpPage() {
  const { t } = useI18n();
  const { name } = useZones();
  const note = t("Saved only: no DHCP server runs on this gateway. Answering DHCP on the production network would conflict with the server that already exists there.");
  return (
    <div className="space-y-6">
      <PageHeader title={t("DHCP")} subtitle={t("Address pools and fixed reservations for the networks served by the gateway.")} />
      <CrudSection<Scope>
        title="Scopes" subtitle="Ranges of addresses handed out on each interface." endpoint="/services/dhcp-scopes" createLabel="New scope" emptyText="No DHCP scopes." note={note}
        columns={[
          { label: "Interface", render: (r) => <span className="font-medium">{name(r.interface_name)}</span> },
          { label: "Network", render: (r) => <span className="font-mono text-xs">{r.subnet_cidr}</span> },
          { label: "Range", render: (r) => <span className="font-mono text-xs">{r.range_start} – {r.range_end}</span> },
          { label: "Gateway", render: (r) => <span className="font-mono text-xs">{r.gateway || "—"}</span> },
          { label: "DNS", render: (r) => <span className="font-mono text-xs">{r.dns_servers || "—"}</span> },
          { label: "Lease", render: (r) => `${Math.round(r.lease_time_sec / 3600)} h` },
        ]}
        fields={[
          { key: "interface_name", label: "Interface", type: "iface", required: true, half: true },
          { key: "subnet_cidr", label: "Network (CIDR)", placeholder: "10.10.0.0/24", required: true, half: true },
          { key: "range_start", label: "First address", placeholder: "10.10.0.100", required: true, half: true },
          { key: "range_end", label: "Last address", placeholder: "10.10.0.200", required: true, half: true },
          { key: "gateway", label: "Gateway", placeholder: "10.10.0.1", half: true },
          { key: "dns_servers", label: "DNS servers", placeholder: "10.10.0.1", half: true },
          { key: "lease_time_sec", label: "Lease time (seconds)", type: "number", initial: "86400", half: true },
        ]}
      />
      <CrudSection<Lease>
        title="Reservations" subtitle="A fixed address for a device, by MAC address." endpoint="/services/dhcp-leases" createLabel="New reservation" emptyText="No reservations."
        columns={[
          { label: "MAC", render: (r) => <span className="font-mono text-xs">{r.mac_address}</span> },
          { label: "IP address", render: (r) => <span className="font-mono text-xs">{r.ip_address}</span> },
          { label: "Name", render: (r) => r.hostname || "—" },
          { label: "VLAN", render: (r) => r.vlan_id ?? "—" },
          { label: "Comment", render: (r) => <span className="text-muted-foreground">{r.comment || "—"}</span> },
        ]}
        fields={[
          { key: "mac_address", label: "MAC", placeholder: "AA:BB:CC:DD:EE:FF", required: true, half: true },
          { key: "ip_address", label: "IP address", placeholder: "10.10.0.20", required: true, half: true },
          { key: "hostname", label: "Name", placeholder: "impressora-sala3", half: true },
          { key: "vlan_id", label: "VLAN", type: "number", half: true },
          { key: "comment", label: "Comment" },
        ]}
      />
    </div>
  );
}
