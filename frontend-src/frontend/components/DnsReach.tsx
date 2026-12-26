"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { putJson, useApply } from "@/components/ApplyNote";
import { FormRow } from "@/components/FormRow";
import { useI18n } from "@/lib/i18n";

type Dns = { serve: boolean; redirect: boolean; internal_domain: string; internal_servers: string[] };
const get = () => fetch("/intel/settings/dns", { cache: "no-store" }).then((r) => (r.ok ? (r.json() as Promise<Dns>) : null)).catch(() => null);

/** Só aparece quando o filtro por DNS não alcança a rede, com o botão que resolve. */
export default function DnsReach() {
  const { t } = useI18n();
  const [d, setD] = useState<Dns | null>(null);
  const { busy, note, apply } = useApply("dnsnet-apply");
  useEffect(() => { get().then(setD); }, []);
  if (!d || (d.serve && !note)) return null;
  if (d.serve) return <div>{note}</div>;
  return <div role="note" className="flex flex-col gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200 sm:flex-row sm:items-center"><div className="flex-1"><p>{t("The gateway's DNS does not answer the network, so this filter reaches no machine. The proxy keeps filtering.")}</p>{note}</div><Button size="sm" disabled={busy} onClick={async () => { if (await apply(() => putJson("/intel/settings/dns", { ...d, serve: true, redirect: true }))) setD({ ...d, serve: true }); }}>{t("Turn on DNS for the network")}</Button></div>;
}

export function DnsService() {
  const { t } = useI18n();
  const [d, setD] = useState<Dns | null>(null);
  const [host, setHost] = useState("");
  const { busy, note, apply } = useApply("dnsnet-apply");
  const load = useCallback(() => get().then(setD), []);
  useEffect(() => { setHost(window.location.hostname); load(); }, [load]);
  if (!d) return null;
  return (
    <Card><h2 className="px-5 pt-4 text-sm font-semibold">{t("DNS service for the network")}</h2><div className="py-2">
      <FormRow label={t("Status")} hint={t("Machines and VPN clients that use {ip} as DNS get the web filter and the names below.", { ip: host })}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={d.serve} onChange={(e) => setD({ ...d, serve: e.target.checked })} />{t("Answer the internal network")}</label></FormRow>
      <FormRow label={t("External DNS")} hint={t("Machines that go through this gateway and use a DNS on the internet (8.8.8.8, 1.1.1.1) are answered here, and DNS over TLS is refused. Internal DNS servers are not touched.")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={d.redirect} disabled={!d.serve} onChange={(e) => setD({ ...d, redirect: e.target.checked })} />{t("Redirect to this gateway")}</label></FormRow>
      <FormRow label={t("Internal domain")} htmlFor="d-dom"><Input id="d-dom" className="text-base sm:text-sm" value={d.internal_domain} onChange={(e) => setD({ ...d, internal_domain: e.target.value })} /></FormRow>
      <FormRow label={t("Servers that know this domain")} htmlFor="d-srv" hint={t("Domain controllers (AD), separated by commas. They also answer the reverse names of the internal network.")}><Input id="d-srv" className="text-base sm:text-sm" value={d.internal_servers.join(", ")} onChange={(e) => setD({ ...d, internal_servers: e.target.value.split(",").map((x) => x.trimStart()) })} /></FormRow>
    </div><div className="flex flex-wrap items-center gap-3 border-t border-border px-5 py-3"><Button disabled={busy} onClick={async () => { await apply(() => putJson("/intel/settings/dns", d)); await load(); }}>{t("Save and apply")}</Button>{note}</div></Card>
  );
}
