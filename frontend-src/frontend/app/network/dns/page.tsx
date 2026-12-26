"use client";

import Link from "next/link";
import { PageHeader } from "@/components/crud";
import { DnsService } from "@/components/DnsReach";
import CrudSection from "@/components/CrudSection";
import TaskButton from "@/components/TaskButton";
import { useI18n } from "@/lib/i18n";

type Override = { id: number; hostname: string; domain: string; ip_address: string; record_type: string; comment: string | null; enabled: boolean };

// Registros locais do DNS do gateway (Unbound) + consulta de diagnóstico.
export default function DnsPage() {
  const { t } = useI18n();
  return (
    <div className="space-y-6">
      <PageHeader title={t("DNS")} subtitle={t("Local records answered by the gateway's DNS (Unbound).")} />
      <DnsService />
      <CrudSection<Override>
        title="Host overrides"
        subtitle="Names the gateway resolves to a fixed address, before asking the upstream DNS."
        endpoint="/services/dns-overrides"
        createLabel="New record"
        emptyText="No local DNS records."
        columns={[
          { label: "Name", render: (r) => <span className="font-medium">{r.hostname === "@" ? r.domain : `${r.hostname}.${r.domain}`}</span> },
          { label: "Type", render: (r) => r.record_type },
          { label: "Address", render: (r) => <span className="font-mono text-xs">{r.ip_address}</span> },
          { label: "Comment", render: (r) => <span className="text-muted-foreground">{r.comment || "—"}</span> },
        ]}
        fields={[
          { key: "hostname", label: "Host", placeholder: "intranet", required: true, half: true, help: "Use @ for the domain itself." },
          { key: "domain", label: "Domain", placeholder: "empresa.local", required: true, half: true },
          { key: "ip_address", label: "IP address", placeholder: "10.0.3.50", required: true, half: true },
          { key: "record_type", label: "Type", type: "select", half: true, initial: "A", options: [{ value: "A", label: "A (IPv4)" }, { value: "AAAA", label: "AAAA (IPv6)" }] },
          { key: "comment", label: "Comment" },
        ]}
      />
      <TaskButton id="dns-apply" label="Apply records to the gateway DNS" busyLabel="Applying records…" help="Writes the records above into Unbound on the gateway, validates and reloads. If validation fails, nothing changes." />

      <p className="text-sm"><Link className="underline underline-offset-2" href="/diagnostics?tool=dns">{t("Test a name (nslookup)")}</Link></p>
    </div>
  );
}
