"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { fieldClass } from "@/components/crud";
import { ACTION, Direction, Objects, Probe, Rule, Verdict, Zone, loadObjects, loadRules, loadZones, simulate } from "@/lib/policy";
import { errText } from "@/lib/engines";
import { describe } from "@/lib/rule-extra";
import { useI18n } from "@/lib/i18n";

const TONE: Record<Rule["action"], string> = { Allow: "text-emerald-700 dark:text-emerald-400", Deny: "text-rose-700 dark:text-rose-400", Drop: "text-rose-700 dark:text-rose-400" };

// Simulação: qual regra decide uma conexão nova. Se nenhuma libera, oferece criar a regra já preenchida.
export default function PolicyTester() {
  const { t } = useI18n();
  const [d, setD] = useState<{ rules: Rule[]; zones: Zone[]; obj: Objects } | null>(null);
  const [p, setP] = useState({ src: "", dst: "", protocol: "TCP" as Probe["protocol"], port: "443" });
  const [v, setV] = useState<Verdict | null | undefined>();
  const [error, setError] = useState("");
  useEffect(() => { Promise.all([loadRules(), loadZones(), loadObjects()]).then(([rules, zones, obj]) => setD({ rules, zones, obj })).catch((e) => setError(errText(e))); }, []);
  const z = (x: Zone | null, dir: Direction, own: Direction) => (dir === own ? t("The gateway") : x ? `${x.zone} · ${x.alias}` : t("unknown"));
  const edit = (x: Partial<typeof p>) => { setP({ ...p, ...x }); setV(undefined); };
  // o que o teste não tem como saber (hora, limites, MAC…) é dito em vez de adivinhado
  const also = v?.rule && v.also ? [...describe(v.also.x, v.rule.action, t), ...(v.also.sport ? [`${t("Source port")} ${v.also.sport}`] : [])] : [];
  // entre redes internas e para a internet a resposta precisa voltar pelo gateway: o NAT resolve sem mexer no outro lado
  const link = v && v.direction === "Both" && v.from && v.to ? `/firewall/rules/new?${new URLSearchParams({ src: p.src.trim(), dst: p.dst.trim(), in: v.from.iface, out: v.to.iface, proto: p.protocol, port: p.protocol === "ICMP" ? "" : p.port, nat: v.from.uplink ? "" : "1" })}` : "";
  return (
    <Card className="p-4">
      <h2 className="text-sm font-semibold">{t("Test the policy")}</h2>
      <p className="mb-3 mt-0.5 text-[13px] text-muted-foreground">{t("Shows which rule would decide a new connection. Nothing is sent to the network. Reputation lists and DoS limits are not considered.")}</p>
      <form className="grid items-end gap-2 sm:grid-cols-[1fr_1fr_140px_100px_auto]" onSubmit={(e) => { e.preventDefault(); if (d) setV(simulate({ src: p.src.trim(), dst: p.dst.trim(), protocol: p.protocol, port: p.protocol === "ICMP" ? null : Number(p.port) || null }, d.rules, d.zones, d.obj)); }}>
        <label className="grid gap-1 text-[13px]">{t("Source IP")}<Input className="text-base sm:text-sm" placeholder="10.0.3.50" value={p.src} onChange={(e) => edit({ src: e.target.value })} /></label>
        <label className="grid gap-1 text-[13px]">{t("Destination IP")}<Input className="text-base sm:text-sm" placeholder="1.1.1.1" value={p.dst} onChange={(e) => edit({ dst: e.target.value })} /></label>
        <label className="grid gap-1 text-[13px]">{t("Protocol")}<select className={`${fieldClass} !h-10`} value={p.protocol} onChange={(e) => edit({ protocol: e.target.value as Probe["protocol"] })}><option>TCP</option><option>UDP</option><option value="ICMP">ICMP (ping)</option></select></label>
        <label className="grid gap-1 text-[13px]">{t("Port")}<Input className="text-base sm:text-sm" inputMode="numeric" disabled={p.protocol === "ICMP"} value={p.port} onChange={(e) => edit({ port: e.target.value.replace(/\D/g, "") })} /></label>
        <Button type="submit" disabled={!d || !p.src.trim() || !p.dst.trim()}>{t("Test")}</Button>
      </form>
      {error && <p role="alert" className="mt-3 text-sm text-rose-600 dark:text-rose-400">{error}</p>}
      {v === null && <p role="alert" className="mt-3 text-sm text-rose-600 dark:text-rose-400">{t("Enter two valid IPv4 addresses.")}</p>}
      {v && <div className="mt-3 flex flex-wrap items-center gap-3"><p role="status" className="text-sm">{z(v.from, v.direction, "Outbound")} → {z(v.to, v.direction, "Inbound")}: {v.unsure ? t("cannot tell: rule “{r}” uses a name that only the gateway resolves.", { r: v.unsure.name }) : <><strong className={TONE[v.action]}>{t(ACTION[v.action])}</strong> · {v.rule ? <Link className="underline underline-offset-2" href={`/firewall/rules/${v.rule.id}`}>{t("rule")} #{v.rule.id} {v.rule.name}</Link> : t("no rule matches: default policy")}{also.length > 0 && <span className="mt-1 block text-[13px] text-muted-foreground">{t("Only if it also meets these conditions, which this test cannot check:")} {also.join("; ")}</span>}</>}</p>
        {!v.unsure && !v.rule && link && <Button size="sm" variant="outline" asChild><Link href={link}>{t("Create a rule that allows it")}</Link></Button>}</div>}
    </Card>
  );
}
