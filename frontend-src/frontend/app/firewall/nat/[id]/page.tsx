"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import ListField from "@/components/ListField";
import TokenInput, { goodToken } from "@/components/TokenInput";
import ZoneSelect from "@/components/ZoneSelect";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { Kind, hole, isV4, oneNet, plainPorts, resolve } from "@/lib/lists";
import { Nat, Objects, Rule, Zone, dstOf, inSpec, loadObjects, loadRules, loadZones } from "@/lib/policy";
import { Extra, readExtra, writeExtra } from "@/lib/rule-extra";
import { useI18n } from "@/lib/i18n";

type Form = { type: Nat["nat_type"]; name: string; enabled: boolean; iface: string; src: string[]; orig: string[]; port: string[]; proto: string; to: string; toPort: string; masq: boolean; log: boolean };
const NEW: Form = { type: "DNAT", name: "", enabled: true, iface: "", src: [], orig: [], port: [], proto: "TCP", to: "", toPort: "", masq: true, log: false };
const text = "text-base sm:text-sm";
const nil = (s: string) => (s.trim() ? s.trim() : null);

export default function NatRulePage() {
  const { t } = useI18n();
  const router = useRouter();
  const id = decodeURIComponent(String(useParams().id));
  const isNew = id === "new";
  const [base, setBase] = useState<Nat | null>(null);
  const [f, setF] = useState<Form | null>(isNew ? NEW : null);
  const [zones, setZones] = useState<Zone[]>([]);
  const [obj, setObj] = useState<Objects>({ addr: [], svc: [], lists: [] });
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    loadZones().then(setZones).catch(() => {}); loadObjects().then(setObj); loadRules().then(setRules).catch(() => {});
    if (isNew) return;
    http<Nat[]>("/nat").then((all) => {
      const r = all.find((x) => x.id === id);
      if (!r) { setError(t("This rule no longer exists.")); return; }
      const masq = r.translated_ip === "0.0.0.0/0";
      setBase(r);
      const x = readExtra({ schedule: r.category as string | null }), list = (v: string | null | undefined) => (!v || /^(any|\*)$/i.test(v) ? [] : v.split(",").map((s) => s.trim()).filter(Boolean));
      const orig = r.original_ip && !/^any$/i.test(r.original_ip) ? [r.original_ip] : [], snat = r.nat_type === "SNAT";
      setF({ type: r.nat_type, name: r.comment ?? "", enabled: r.enabled, iface: r.interface ?? "", src: x.src && !snat ? x.src : r.source_ip ? [r.source_ip] : [], orig: (snat ? x.src : x.dst) ?? orig, port: x.dport ?? list(r.original_port_spec || String(r.original_port ?? "")), proto: r.protocol, to: masq ? "" : r.translated_ip, toPort: r.translated_port_spec || String(r.translated_port ?? ""), masq, log: r.log_enabled });
    }).catch((e) => setError(errText(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);
  const set = (p: Partial<Form>) => { if (f) { setF({ ...f, ...p }); setError(""); } };
  // lista criada em outra aba aparece ao voltar para cá
  useEffect(() => { const again = () => loadObjects().then(setObj); window.addEventListener("focus", again); return () => window.removeEventListener("focus", again); }, []);

  // um endereço só: IP sem máscara ou um objeto "host" cadastrado
  const host = (v: string) => (isV4(v) && !v.includes("/")) || obj.addr.some((o) => o.name === v && o.address_type === "host");
  const save = async () => {
    if (!f) return;
    const dnat = f.type === "DNAT", snat = f.type === "SNAT", one = f.type === "OneToOne", masq = snat && f.masq;
    const to = f.to.trim(), toPort = f.toPort.trim();
    const fail = (msg: string) => { setError(msg); window.scrollTo({ top: 0 }); };
    const fields: [string[], Kind][] = [...(dnat ? [[f.src, "ip"], [f.port, "port"]] as [string[], Kind][] : []), [f.orig, "ip"]];
    for (const [toks, kind] of fields) for (const v of toks) if (!goodToken(v, kind, obj)) return fail(v.startsWith("@") ? t("The list “{x}” does not exist or is empty.", { x: v.slice(1) }) : t("Not a valid value: {x}", { x: v }));
    // campos sem os quais a tradução não funciona, ou faz mais do que o esperado
    if (!masq && !to) return fail(t("Enter the translated address."));
    if (!masq && !host(to)) return fail(t("The translated address must be a single IP, for example 10.0.3.50."));
    if (one && !(f.orig.length === 1 && host(f.orig[0]))) return fail(t("Enter a single external address."));
    if (snat && !f.orig.length) return fail(t("Enter the source network. Without it, all traffic through the gateway would have its source changed."));
    if (dnat && !f.port.length && !f.orig.length) return fail(t("Enter the original address or port; otherwise all traffic would be redirected."));
    if (dnat && toPort && !(/^\d+$/.test(toPort) && +toPort >= 1 && +toPort <= 65535)) return fail(t("The translated port must be a single number."));
    if (dnat && toPort && !f.port.length) return fail(t("To change the port, enter the destination port too."));
    const x: Extra = {};
    const net = (toks: string[], k: "src" | "dst") => { if (!toks.length) return null; if (oneNet(toks)) return toks[0]; x[k] = toks; return hole(); };
    const port = () => { if (!dnat || !f.port.length) return null; if (plainPorts(f.port)) return f.port.join(","); x.dport = f.port; return "1"; };
    const source = dnat ? net(f.src, "src") : null, original = one ? f.orig[0] : net(f.orig, snat ? "src" : "dst"), ports = port();
    const extra = writeExtra(x);
    setSaving(true); setError("");
    const body = { ...(base ?? {}), nat_type: f.type, comment: nil(f.name), enabled: f.enabled, interface: dnat ? f.iface || null : null, source_ip: source, original_ip: original ?? "any", original_port: null, original_port_spec: ports, protocol: f.proto, translated_ip: masq ? "0.0.0.0/0" : to, translated_port: null, translated_port_spec: dnat ? nil(f.toPort) : null, log_enabled: dnat && f.log, category: extra === "always" ? null : extra };
    try { await http(isNew ? "/nat" : `/nat/${encodeURIComponent(id)}`, { method: isNew ? "POST" : "PUT", body: JSON.stringify(body) }); router.push("/firewall/nat"); }
    catch (e) { setError(errText(e)); setSaving(false); window.scrollTo({ top: 0 }); }
  };
  const field = (k: "to" | "toPort" | "name", label: string, ph = "", hint?: string) => f && <FormRow label={label} htmlFor={`n-${k}`} hint={hint}><Input id={`n-${k}`} className={text} placeholder={ph} value={f[k]} onChange={(e) => set({ [k]: e.target.value })} /></FormRow>;
  // um campo digitado e, separado, o campo de listas
  const multi = (k: "src" | "orig" | "port", label: string, list: string, ph: string, hint?: string) => f && <>
    <FormRow label={label} htmlFor={`n-${k}`} hint={hint}><TokenInput id={`n-${k}`} kind={k === "port" ? "port" : "ip"} book={obj} label={label} placeholder={ph} value={f[k]} onChange={(v) => set({ [k]: v })} /></FormRow>
    <ListField id={`n-${k}-list`} label={list} kind={k === "port" ? "port" : "ip"} book={obj} value={f[k]} onChange={(v) => set({ [k]: v })} /></>;
  // a tradução não libera nada: avisa quando nenhuma regra ativa permite chegar ao servidor
  const target = f && f.type === "DNAT" && host(f.to.trim()) ? obj.addr.find((o) => o.name === f.to.trim())?.value ?? f.to.trim() : "";
  const blocked = !!target && !!rules && !rules.some((r) => r.enabled && r.action === "Allow" && r.direction === "Both" && (!dstOf(r).length || dstOf(r).some((d) => resolve(d, "ip", obj)?.some((v) => inSpec(target, v))) !== !!r.destination_invert));

  return (
    <div className="space-y-5">
      <PageHeader title={isNew ? t("Add NAT rule") : base?.comment || t("NAT rule")} />
      <Alerts error={error} />
      {!f && !error && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
      {f && (
        <form onSubmit={(e) => { e.preventDefault(); save(); }}>
          <Card>
            <FormSection title={t("General")}>
              {field("name", t("Name"))}
              <FormRow label={t("NAT type")} hint={f.type === "DNAT" ? t("Publishes an internal server: what arrives at the original address goes to the translated one.") : f.type === "SNAT" ? t("Changes the source address of what leaves. Applies to every outgoing interface; to use only the WAN, turn on NAT in the firewall rule.") : t("Links an external address to an internal one, in both directions.")}>
                <div role="radiogroup" aria-label={t("NAT type")} className="flex flex-wrap gap-5 sm:pt-2">{([["DNAT", "Destination (DNAT)"], ["SNAT", "Source (SNAT)"], ["OneToOne", "One-to-one"]] as const).map(([v, l]) => <label key={v} className="flex items-center gap-2 text-sm"><input type="radio" name="type" className="h-4 w-4 accent-blue-600" checked={f.type === v} onChange={() => set({ type: v })} />{t(l)}</label>)}</div></FormRow>
              <FormRow label={t("Status")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={f.enabled} onChange={(e) => set({ enabled: e.target.checked })} />{t("Rule enabled")}</label></FormRow>
            </FormSection>
            <FormSection title={t("Original")}>
              {f.type === "DNAT" && <><FormRow label={t("Incoming interface")} htmlFor="n-if"><ZoneSelect id="n-if" value={f.iface} anyLabel={t("Any interface")} zones={zones} onChange={(v) => set({ iface: v })} /></FormRow>{multi("src", t("Source"), t("Source address list"), t("Any host"))}</>}
              {multi("orig", f.type === "SNAT" ? `${t("Source network")} *` : f.type === "DNAT" ? `${t("Destination address")} *` : `${t("External address")} *`, t("Address list"), f.type === "SNAT" ? "10.0.0.0/16" : "203.0.113.10", f.type === "DNAT" ? t("Fill in the destination address, the destination port or both.") : undefined)}
              {f.type === "DNAT" && <><FormRow label={t("Protocol")} htmlFor="n-pr"><select id="n-pr" className={fieldClass} value={f.proto} onChange={(e) => set({ proto: e.target.value })}><option>TCP</option><option>UDP</option><option>TCP/UDP</option></select></FormRow>{multi("port", `${t("Destination port")} *`, t("Port list"), "443", t("One or more: port, range (8000-8100) or service."))}</>}
            </FormSection>
            <FormSection title={t("Translated")}>
              {f.type === "SNAT" && <FormRow label={t("New source")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={f.masq} onChange={(e) => set({ masq: e.target.checked })} />{t("Address of the outgoing interface")}</label></FormRow>}
              {!(f.type === "SNAT" && f.masq) && field("to", `${f.type === "OneToOne" ? t("Internal address") : t("Translated address")} *`, "10.0.3.50")}
              {f.type === "DNAT" && <>{field("toPort", t("Translated port"), "", t("Empty keeps the original port."))}<FormRow label={t("Log")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={f.log} onChange={(e) => set({ log: e.target.checked })} />{t("Log matching traffic")}</label></FormRow></>}
            </FormSection>
          </Card>
          <p className="mt-3 text-[13px] text-muted-foreground">{t("* Required for the rule to work.")}</p>
          {blocked && <p role="status" className="mt-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200">{t("No enabled firewall rule allows access to {x}: without one, this publication will not work.", { x: target })}</p>}
          {f.type === "DNAT" && <p className="mt-3 text-[13px] text-muted-foreground">{t("The translation does not allow the traffic by itself: also create a firewall rule to the internal server.")}</p>}
          <div className="sticky bottom-0 mt-4 flex gap-2 border-t border-border bg-background py-3"><Button type="submit" disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button><Button variant="ghost" asChild><Link href="/firewall/nat">{t("Cancel")}</Link></Button></div>
        </form>
      )}
    </div>
  );
}
