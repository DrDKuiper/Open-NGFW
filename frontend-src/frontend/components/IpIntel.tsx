"use client";

import { Intel, flag, shortOrg, useIntel } from "@/lib/intel";
import { useI18n } from "@/lib/i18n";

// Rótulo curto ao lado de um IP: bandeira + país (ou "rede interna") + organização do ASN.
export function IntelTag({ intel, org = true }: { intel?: Intel; org?: boolean }) {
  const { t } = useI18n();
  if (!intel) return null;
  if (intel.scope !== "public") {
    const label = intel.scope === "private" ? (intel.local?.hostname ? intel.local.hostname.split(".")[0] : t("internal")) : t(intel.scope);
    return <span className="ml-1.5 text-xs text-muted-foreground" title={intel.local?.hostname ?? undefined}>{label}</span>;
  }
  return (
    <span className="ml-1.5 whitespace-nowrap text-xs text-muted-foreground" title={[intel.country, intel.asn ? `AS${intel.asn}` : "", intel.org].filter(Boolean).join(" · ")}>
      {intel.cc ? <><span aria-hidden="true">{flag(intel.cc)}</span> {intel.cc}</> : "—"}{org && intel.org ? ` · ${shortOrg(intel.org, 22)}` : ""}
    </span>
  );
}

// Bloco de detalhes de um IP (usado nas janelas de detalhe).
export function IntelDetails({ ip, title, port, action }: { ip: string; title: string; port?: number | null; action?: React.ReactNode }) {
  const { t, locale } = useI18n();
  const data = useIntel(ip && ip !== "-" ? [ip] : [], { rdns: true, locale });
  const i = data[ip];
  const rows: [string, React.ReactNode][] = [];
  if (!ip || ip === "-") return null;
  rows.push(["Address", <span key="a" className="font-mono">{ip}</span>]);
  if (port) rows.push(["Port", <span key="po" className="font-mono">{port}</span>]);
  if (!i) rows.push(["", t("Loading…")]);
  else {
    rows.push(["Scope", t(i.scope === "public" ? "public (internet)" : i.scope === "private" ? "internal network" : i.scope)]);
    if (i.rdns) rows.push(["Name (reverse DNS)", <span key="r" className="break-all font-mono text-xs">{i.rdns}</span>]);
    if (i.scope === "public") {
      rows.push(["Country", i.cc ? <span key="c">{flag(i.cc)} {i.country} ({i.cc}){i.continent ? ` · ${i.continent}` : ""}</span> : t("not in the GeoIP database")]);
      rows.push(["Network (ASN)", i.asn ? <span key="n">AS{i.asn} · {i.org}</span> : "—"]);
    }
    if (i.local) {
      if (i.local.mac) rows.push(["MAC", <span key="m" className="font-mono text-xs">{i.local.mac}</span>]);
      if (i.local.vendor) rows.push(["Manufacturer", i.local.vendor]);
      if (i.local.device_type) rows.push(["Device type", i.local.device_type]);
      if (i.local.vlan) rows.push(["VLAN", i.local.vlan]);
      if (i.local.open_ports.length) rows.push(["Open ports", <span key="p" className="font-mono text-xs">{i.local.open_ports.join(", ")}</span>]);
      if (i.local.last_seen) rows.push(["Last seen", i.local.last_seen]);
    } else if (i.scope === "private") rows.push(["Inventory", t("not found by network discovery")]);
  }
  return (
    <section className="min-w-0 rounded-lg border border-border p-4">
      <div className="mb-2 flex min-h-8 items-center justify-between gap-3"><h3 className="text-sm font-semibold">{t(title)}</h3>{action}</div>
      <dl>{rows.map(([k, v], n) => <div key={n} className="grid grid-cols-[8.5rem_1fr] gap-3 py-1 text-sm"><dt className="text-muted-foreground">{k ? t(k) : ""}</dt><dd className="min-w-0 break-words">{v}</dd></div>)}</dl>
    </section>
  );
}
