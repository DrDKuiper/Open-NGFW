"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Ban, Check, Copy, Minus, Plus, X } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import ListField from "@/components/ListField";
import ReplayPanel from "@/components/ReplayPanel";
import RuleStats, { useRuleRates } from "@/components/RuleStats";
import TokenInput, { goodToken } from "@/components/TokenInput";
import ZoneSelect from "@/components/ZoneSelect";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { ACTION, Direction, Objects, Rule, SCOPE, Zone, loadObjects, dstOf, inSpec, loadRules, loadZones, portsOf, show, sportsOf, srcOf } from "@/lib/policy";
import { BY, DAYS, DSCP, Extra, FieldError, ICMP, OPTS, PER, PROTOS, Raw, Tab, TTL_OP, describe, fromRaw, protoName, readExtra, toRaw, writeExtra } from "@/lib/rule-extra";
import { Kind, hole, oneNet, plainPorts, resolve } from "@/lib/lists";
import { SERVICES, findService } from "@/lib/services";
import { resetCounters, useStats } from "@/lib/stats";
import { specName } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

type Form = { name: string; comment: string; enabled: boolean; action: Rule["action"]; direction: Direction; protocol: Rule["protocol"]; from: string; src: string[]; srcInv: boolean; to: string; dst: string[]; dstInv: boolean; sport: string[]; port: string[]; log: boolean; nat: boolean; gateway: string; x: Raw };
const NEW: Form = { name: "", comment: "", enabled: true, action: "Allow", direction: "Both", protocol: "TCP", from: "", src: [], srcInv: false, to: "", dst: [], dstInv: false, sport: [], port: [], log: true, nat: false, gateway: "", x: toRaw({}) };
const ACT = { Allow: { icon: Check, tone: "text-emerald-700 dark:text-emerald-400", about: "Lets the connection through." }, Deny: { icon: X, tone: "text-amber-700 dark:text-amber-400", about: "Blocks and tells the source. Good for internal users: the program fails right away." }, Drop: { icon: Ban, tone: "text-rose-700 dark:text-rose-400", about: "Blocks in silence. Good for the internet: gives nothing away to scanners." } } as const;
const text = "text-base sm:text-sm";
const nil = (s: string) => (s.trim() && !/^any$/i.test(s.trim()) ? s.trim() : null);

// Condição opcional: "+" acrescenta, "−" tira. Fechada, não limita nada.
function Cond({ label, id, on, add, remove, hint, children }: { label: string; id: string; on: boolean; add: () => void; remove: () => void; hint: string; children: React.ReactNode }) {
  const { t } = useI18n();
  const btn = "flex h-9 w-9 flex-none items-center justify-center rounded-md border border-input text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary";
  return (
    <FormRow label={label} hint={on ? hint : undefined}>
      {on ? <div className="flex items-start gap-2"><div role="group" aria-label={label} id={id} className="min-w-0 flex-1">{children}</div><button type="button" className={btn} onClick={remove} title={t("Remove condition")} aria-label={`${t("Remove condition")}: ${label}`}><Minus className="h-4 w-4" /></button></div>
        : <div className="flex items-center gap-3"><button type="button" className={btn} onClick={add} title={t("Add condition")} aria-label={`${t("Add condition")}: ${label}`}><Plus className="h-4 w-4" /></button><span className="text-[13px] text-muted-foreground">{hint}</span></div>}
    </FormRow>
  );
}

export default function RulePage() {
  const { t } = useI18n();
  const router = useRouter();
  const id = String(useParams().id);
  const isNew = id === "new";
  const [base, setBase] = useState<Rule | null>(null);
  const [f, setF] = useState<Form | null>(null);
  const [tab, setTab] = useState<Tab>("general");
  const [zones, setZones] = useState<Zone[]>([]);
  const [obj, setObj] = useState<Objects>({ addr: [], svc: [], lists: [] });
  const [gws, setGws] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const { stats, reload } = useStats();
  const points = useRuleRates(id, stats);
  const tabs = useRef<HTMLDivElement>(null);

  useEffect(() => {
    loadZones().then(setZones).catch(() => {}); loadObjects().then(setObj); http<{ name: string }[]>("/network/gateways-config").then((g) => setGws(g.map((x) => x.name))).catch(() => {});
    const q = new URLSearchParams(window.location.search);
    if (isNew && q.has("src")) {                             // vindo do teste de regra
      const g = (k: string) => q.get(k) ?? ""; const proto = (["TCP", "UDP", "ICMP"] as const).find((x) => x === g("proto")) ?? "Any";
      setF({ ...NEW, protocol: proto, from: g("in"), to: g("out"), src: g("src").split(",").filter(Boolean), srcInv: g("srcInv") === "1", dst: g("dst").split(",").filter(Boolean), dstInv: g("dstInv") === "1", port: [g("port")].filter(Boolean), nat: g("nat") === "1" }); return;
    }
    const from = isNew ? q.get("from") : id;
    if (!from) { setF(NEW); return; }
    loadRules().then((all) => {
      const r = all.find((x) => x.id === from);
      if (!r) { setError(t("This rule no longer exists.")); return; }
      if (!isNew) setBase(r);
      const x = toRaw(readExtra(r)), [n, per] = (r.rate_limit ?? "").split("/");
      if (n && !x.rate) x.rate = { n, per: per in PER ? (per as keyof typeof PER) : "second", burst: "5", by: "all" };   // limite no formato antigo
      setF({ name: isNew ? `${r.name} (${t("copy")})` : r.name, comment: r.comment ?? "", enabled: isNew ? false : r.enabled, action: r.action, direction: r.direction, protocol: r.protocol, from: r.in_interface ?? "", src: srcOf(r), srcInv: r.source_invert, to: r.out_interface ?? "", dst: dstOf(r), dstInv: r.destination_invert, sport: sportsOf(r), port: portsOf(r), log: r.log_traffic, nat: r.nat_enabled, gateway: r.gateway ?? "", x });
    }).catch((e) => setError(errText(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  // lista criada em outra aba aparece ao voltar para cá
  useEffect(() => { const again = () => loadObjects().then(setObj); window.addEventListener("focus", again); return () => window.removeEventListener("focus", again); }, []);

  const ports = f?.protocol === "TCP" || f?.protocol === "UDP";
  const nat = !!f && f.nat && f.direction === "Both" && f.action === "Allow";
  const extra = (): Extra => (f ? fromRaw(f.x, { protocol: f.protocol, direction: f.direction, from: !!f.from, to: !!f.to, sport: !!f.sport.length, dport: !!f.port.length, nat }) : {});
  const build = (draft = false): Partial<Rule> | undefined => {
    if (!f) return;
    const fail = (where: Tab, msg: string) => { setTab(where); setError(msg); window.scrollTo({ top: 0 }); return undefined; };
    if (!draft && !f.name.trim()) return fail("general", t("Name is required"));
    let x: Extra;
    try { x = extra(); } catch (e) { if (e instanceof FieldError) return fail(e.tab, t(e.message, e.vars && { ...e.vars, ...(e.vars.f ? { f: t(String(e.vars.f)) } : {}) })); throw e; }
    const fields: [string[], Kind, Tab][] = [[f.src, "ip", "general"], [f.dst, "ip", "general"], ...(ports ? [[f.port, "port", "general"], [f.sport, "port", "general"]] as [string[], Kind, Tab][] : []), ...(x.mac ? [[x.mac, "mac", "advanced"]] as [string[], Kind, Tab][] : [])];
    // o backend também conhece IPv6 sozinho no campo
    for (const [toks, kind, where] of fields) for (const v of toks) if (!goodToken(v, kind, obj) && !(kind === "ip" && toks.length === 1 && v.includes(":"))) return fail(where, v.startsWith("@") ? t("The list “{x}” does not exist or is empty.", { x: v.slice(1) }) : t("Not a valid value: {x}", { x: v }));
    const net = (toks: string[], inv: boolean, k: "src" | "dst") => { if (!toks.length) return null; if (oneNet(toks) && !(k === "src" && inv && nat)) return toks[0]; x[k] = toks; return hole(); };
    const port = (toks: string[], k: "sport" | "dport") => { if (!ports || !toks.length) return null; if (plainPorts(toks)) return toks.join(","); x[k] = toks; return "1"; };
    const source_ip = net(f.src, f.srcInv, "src"), destination_ip = net(f.dst, f.dstInv, "dst"), src_port_spec = port(f.sport, "sport"), dst_port_spec = port(f.port, "dport");
    // sem isto a regra é gravada e não faz o que a tela mostra
    if (nat && !f.to) return fail("general", t("With NAT on, choose the destination zone or interface (usually WAN)."));
    const activeZones = [f.direction !== "Outbound" ? f.from : "", f.direction !== "Inbound" ? f.to : ""];
    const empty = activeZones.find((z) => z && f.enabled && zones.length > 0 && !zones.some((y) => y.iface === z || y.zone === z));
    if (empty) return fail("general", t("The zone “{x}” has no interface, so the rule would never match. Add one in Network > Zones or save the rule disabled.", { x: empty }));
    return {
      ...(base ?? {}), name: f.name.trim(), comment: nil(f.comment), enabled: f.enabled, action: f.action, direction: f.direction, protocol: f.protocol,
      in_interface: f.direction === "Outbound" ? null : f.from || null, out_interface: f.direction === "Inbound" ? null : f.to || null, source_ip, destination_ip, source_invert: f.srcInv && !!f.src.length, destination_invert: f.dstInv && !!f.dst.length,
      source_port: null, src_port_spec, destination_port: null, dst_port_spec, log_traffic: f.log, nat_enabled: nat, rate_limit: null, gateway: f.gateway || null, schedule: writeExtra(x),
    };
  };
  const save = async () => {
    const body = build();
    if (!body) return;
    setSaving(true); setError("");
    try { await http(isNew ? "/rules" : `/rules/${id}`, { method: isNew ? "POST" : "PUT", body: JSON.stringify(body) }); router.push("/firewall/rules"); }
    catch (e) { setError(errText(e)); setSaving(false); window.scrollTo({ top: 0 }); }
  };

  // a regra nova entra no fim da lista; a editada fica no lugar em que está
  const changed = (rules: Rule[]): Rule[] | null => {
    const body = build(true); if (!body) return null;
    const mine = { ...body, id, name: body.name || t("this rule") } as Rule;
    return isNew ? [...rules, mine] : rules.map((r) => (r.id === id ? mine : r));
  };
  const set = (p: Partial<Form>) => { if (f) { setF({ ...f, ...p }); setError(""); } };
  const setX = (p: Partial<Raw>) => f && set({ x: { ...f.x, ...p } });
  const except = (on: boolean, change: (v: boolean) => void) => <label className="mt-2 flex items-center gap-2 text-sm"><input type="checkbox" checked={on} onChange={(e) => change(e.target.checked)} />{t("Match everything except this")}</label>;
  const zoneSel = (k: "from" | "to") => f && <><ZoneSelect id={`r-${k}`} value={f[k]} anyLabel={t("Any zone")} zones={zones} onChange={(v) => set({ [k]: v })} />{f[k] && except(f.x[k === "from" ? "inInv" : "outInv"], (v) => setX({ [k === "from" ? "inInv" : "outInv"]: v }))}</>;
  const hostIn = (k: "src" | "dst") => f && <><TokenInput id={`r-${k}`} kind="ip" book={obj} label={t(k === "src" ? "Source" : "Destination")} placeholder={t("Any host")} value={f[k]} onChange={(v) => set({ [k]: v })} />{f[k].length > 0 && except(f[`${k}Inv`], (v) => set({ [`${k}Inv`]: v }))}</>;
  const num = (label: string, value: string, change: (v: string) => void) => <Input aria-label={label} className={text} inputMode="numeric" value={value} onChange={(e) => change(e.target.value.replace(/\D/g, ""))} />;
  const pick = (label: string, value: string, opts: (readonly [string, string])[], change: (v: string) => void) => <select aria-label={label} className={`${fieldClass} !h-10`} value={value} onChange={(e) => change(e.target.value)}>{opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>;
  const span = (k: "len" | "mss") => f?.x[k] && <div className="flex items-center gap-2">{num(t("From"), f.x[k][0], (v) => setX({ [k]: [v, f.x[k]![1]] }))}<span className="text-sm text-muted-foreground">{t("to")}</span>{num(t("To"), f.x[k][1], (v) => setX({ [k]: [f.x[k]![0], v] }))}</div>;

  const x = f?.x;
  // origem e destino na mesma rede interna: os equipamentos se falam direto e a regra quase nunca é consultada
  const inside = f && f.direction === "Both" && f.dst.length && !f.dstInv ? zones.filter((z) => !z.uplink && (f.to === z.iface || f.to === z.zone) && !f.x.outInv && !f.x.inInv && (f.from === z.iface || f.from === z.zone)) : [];
  const local = (toks: string[]) => toks.every((k) => resolve(k, "ip", obj)?.every((v) => inside.some((z) => z.ipv4.some((a) => inSpec(v.split(/[/-]/)[0], a)))));
  const sameNet = !!f && inside.length > 0 && !f.srcInv && local(f.dst) && local(f.src);
  const count = (keys: (keyof Raw)[]) => (x ? keys.filter((k) => x[k] !== undefined).length : 0);
  const TABS: [Tab, string, number][] = [["general", "General", 0], ["advanced", "Advanced", count(["via", "mac", "dscp", "ttl", "len", "opt", ...(f?.protocol === "ICMP" ? ["icmp" as const] : []), ...(f?.protocol === "TCP" ? ["mss" as const] : [])])], ["limits", "Limits and schedule", count(["rate", "conns", "time"])], ["action", "Action", 0], ...(isNew ? [] : [["stats", "Statistics", 0] as [Tab, string, number]])];
  const move = (e: React.KeyboardEvent) => { const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (!d) return; e.preventDefault(); const i = (TABS.findIndex((y) => y[0] === tab) + d + TABS.length) % TABS.length; setTab(TABS[i][0]); (tabs.current?.children[i] as HTMLElement)?.focus(); };

  // resumo ao lado: o que a regra faz, em palavras, enquanto é editada
  const words = () => {
    if (!f) return null;
    let more: string[] = []; try { more = describe(extra(), f.action, t); } catch { more = [t("There is a condition still to be filled in.")]; }
    const list = (v: string[]) => v.map((y) => (y.startsWith("@") ? `${t("List")} ${y.slice(1)}` : y)).join(", ");
    const end = (z: string, inv: boolean, h: string[], hInv: boolean) => [z ? `${inv ? t("except") + " " : ""}${specName(z, zones, "")}` : t("Any zone"), h.length ? `${hInv ? t("except") + " " : ""}${list(h)}` : t("Any host")].join(" · ");
    const svc = f.protocol === "Any" ? (f.x.proto !== undefined ? protoName(Number(f.x.proto)) : t("Any service")) : `${f.protocol}${ports && f.port.length ? ` ${f.x.dportInv ? t("except") + " " : ""}${list(f.port)}` : ""}`;
    const rows: [string, string][] = [["Source", f.direction === "Outbound" ? `${t("The gateway")}${f.src.length ? ` · ${list(f.src)}` : ""}` : end(f.from, f.x.inInv, f.src, f.srcInv)], ["Destination", f.direction === "Inbound" ? `${t("The gateway")}${f.dst.length ? ` · ${list(f.dst)}` : ""}` : end(f.to, f.x.outInv, f.dst, f.dstInv)], ["Service", svc + (ports && f.sport.length ? ` · ${t("Source port")} ${f.x.sportInv ? t("except") + " " : ""}${list(f.sport)}` : "")]];
    return <><p className={`text-base font-semibold ${ACT[f.action].tone}`}>{t(ACTION[f.action])}{!f.enabled && <span className="font-normal text-muted-foreground"> ({t("Disabled").toLowerCase()})</span>}</p>
      <dl className="mt-3 space-y-2.5">{rows.map(([k, v]) => <div key={k}><dt className="text-xs text-muted-foreground">{t(k)}</dt><dd className="text-sm [overflow-wrap:anywhere]">{v}</dd></div>)}
        {more.length > 0 && <div><dt className="text-xs text-muted-foreground">{t("Only when")}</dt><dd><ul className="mt-0.5 list-disc space-y-1 pl-4 text-sm">{more.map((m) => <li key={m}>{m}</li>)}</ul></dd></div>}</dl></>;
  };

  return (
    <div className="space-y-5">
      <PageHeader title={isNew ? t("Add rule") : f?.name || t("Firewall rule")} subtitle={isNew ? t("New rules go to the end of the list; adjust the order afterwards.") : `ID #${id}`}>{!isNew && <Button size="sm" variant="outline" asChild><a href={`/firewall/rules/new?from=${id}`}><Copy className="mr-2 h-3.5 w-3.5" />{t("Clone")}</a></Button>}</PageHeader>
      <Alerts error={error} />
      {!f && !error && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
      {f && x && (
        <form onSubmit={(e) => { e.preventDefault(); save(); }}>
          <datalist id="catalog">{SERVICES.map((s) => <option key={s.name} value={s.name}>{`${s.proto} ${s.ports}`}</option>)}</datalist>
          <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_300px]">
            <Card className="min-w-0">
              <div ref={tabs} role="tablist" aria-label={t("Firewall rule")} onKeyDown={move} className="flex flex-wrap border-b border-border px-2">
                {TABS.map(([k, l, n]) => <button key={k} type="button" role="tab" id={`tab-${k}`} aria-selected={tab === k} aria-controls="rule-panel" tabIndex={tab === k ? 0 : -1} onClick={() => setTab(k)} className={`-mb-px border-b-2 px-3 py-2.5 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary ${tab === k ? "border-primary font-medium" : "border-transparent text-muted-foreground hover:text-foreground"}`}>{t(l)}{n > 0 && <span className="ml-1.5 rounded-full bg-primary px-1.5 text-[11px] font-medium text-primary-foreground">{n}</span>}</button>)}
              </div>
              <div role="tabpanel" id="rule-panel" aria-labelledby={`tab-${tab}`}>
                {tab === "general" && <>
                  <FormSection title={t("Identification")}>
                    <FormRow label={`${t("Name")} *`} htmlFor="r-name"><Input id="r-name" className={text} value={f.name} onChange={(e) => set({ name: e.target.value })} /></FormRow>
                    <FormRow label={t("Description")} htmlFor="r-c"><Input id="r-c" className={text} value={f.comment} onChange={(e) => set({ comment: e.target.value })} /></FormRow>
                    <FormRow label={t("Status")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={f.enabled} onChange={(e) => set({ enabled: e.target.checked })} />{t("Rule enabled")}</label></FormRow>
                    <FormRow label={t("Traffic")} htmlFor="r-dir" hint={f.direction === "Both" ? t("Between networks, for example from LAN to the internet.") : f.direction === "Inbound" ? t("Access to services of this gateway. The panel, SSH and proxy are already open to the internal network; other ports are also closed by the system firewall (UFW).") : t("Connections that the gateway itself opens. Allowed by default.")}><select id="r-dir" className={fieldClass} value={f.direction} onChange={(e) => set({ direction: e.target.value as Direction })}>{([["Both", "forward"], ["Inbound", "input"], ["Outbound", "output"]] as const).map(([d, c]) => <option key={d} value={d}>{t(SCOPE[d])} ({c})</option>)}</select></FormRow>
                  </FormSection>
                  <FormSection title={t("Source")}>
                    {f.direction !== "Outbound" && <FormRow label={t("Zone or interface")} htmlFor="r-from">{zoneSel("from")}</FormRow>}
                    <FormRow label={t("Network or host")} htmlFor="r-src" hint={t("One or more: IP, network (CIDR), range (10.0.0.1-10.0.0.9) or registered object. Separate with a comma or Enter.")}>{hostIn("src")}</FormRow>
                    <ListField id="r-src-list" label={t("Address list")} kind="ip" book={obj} value={f.src} onChange={(v) => set({ src: v })} />
                  </FormSection>
                  <FormSection title={t("Destination and service")}>
                    {f.direction !== "Inbound" && <FormRow label={`${t("Zone or interface")}${nat ? " *" : ""}`} htmlFor="r-to" hint={nat ? t("Required because NAT is on.") : undefined}>{zoneSel("to")}</FormRow>}
                    <FormRow label={t("Network or host")} htmlFor="r-dst" hint={sameNet ? <span className="text-amber-700 dark:text-amber-400">{t("Source and destination are on the same network: this equipment talks directly, without passing through the gateway, so the rule will probably have no effect.")}</span> : undefined}>{hostIn("dst")}</FormRow>
                    <ListField id="r-dst-list" label={t("Address list")} kind="ip" book={obj} value={f.dst} onChange={(v) => set({ dst: v })} />
                    <FormRow label={t("Service")} htmlFor="r-svc" hint={t("Optional: pick a common service to fill in the protocol and port.")}><Input id="r-svc" list="catalog" className={text} placeholder={t("RDP, WhatsApp, Zabbix…")} defaultValue="" onChange={(e) => { const s = findService(e.target.value); if (s) set({ protocol: s.proto, port: s.ports.split(","), x: { ...f.x, proto: undefined } }); }} /></FormRow>
                    <FormRow label={t("Protocol")} htmlFor="r-proto"><select id="r-proto" className={fieldClass} value={f.protocol !== "Any" ? f.protocol : x.proto === undefined ? "Any" : PROTOS.some((p) => String(p[0]) === x.proto) ? x.proto : "other"} onChange={(e) => { const v = e.target.value; const known = v === "Any" || v === "TCP" || v === "UDP" || v === "ICMP"; set({ protocol: known ? v : "Any", x: { ...f.x, proto: known ? undefined : v === "other" ? "" : v } }); }}>
                      <option value="Any">{t("Any")}</option><option>TCP</option><option>UDP</option><option>ICMP</option><optgroup label={t("Other protocols")}>{PROTOS.map(([n, l]) => <option key={n} value={n}>{l} ({n})</option>)}<option value="other">{t("Another number…")}</option></optgroup></select>
                      {f.protocol === "Any" && x.proto !== undefined && !PROTOS.some((p) => String(p[0]) === x.proto) && <div className="mt-2">{num(t("Protocol number"), x.proto, (v) => setX({ proto: v }))}</div>}</FormRow>
                    {ports && <><FormRow label={t("Destination port")} htmlFor="r-port" hint={t("Empty means any port. One or more: port, range (8000-8100) or service.")}><TokenInput id="r-port" kind="port" book={obj} label={t("Destination port")} placeholder={t("Any")} value={f.port} onChange={(v) => set({ port: v })} />{f.port.length > 0 && except(x.dportInv, (v) => setX({ dportInv: v }))}</FormRow>
                      <ListField id="r-port-list" label={t("Port list")} kind="port" book={obj} value={f.port} onChange={(v) => set({ port: v })} />
                      <FormRow label={t("Source port")} htmlFor="r-sport" hint={t("Rarely needed: programs use a random source port.")}><TokenInput id="r-sport" kind="port" book={obj} label={t("Source port")} placeholder={t("Any")} value={f.sport} onChange={(v) => set({ sport: v })} />{f.sport.length > 0 && except(x.sportInv, (v) => setX({ sportInv: v }))}</FormRow>
                      <ListField id="r-sport-list" label={t("Source port list")} kind="port" book={obj} value={f.sport} onChange={(v) => set({ sport: v })} /></>}
                  </FormSection>
                </>}
                {tab === "advanced" && <>
                  <p className="px-5 py-3 text-[13px] text-muted-foreground">{t("All optional. Each condition added makes the rule narrower: the connection must meet all of them.")}</p>
                  <FormSection title={t("Connection")}>
                    {f.direction === "Both" && <Cond id="c-via" label={t("Port publication (DNAT)")} on={!!x.via} add={() => setX({ via: "nat" })} remove={() => setX({ via: undefined })} hint={t("Tells apart what came through a published port.")}>{pick(t("Port publication (DNAT)"), x.via ?? "nat", [["nat", t("Only what came through a publication")], ["direct", t("Only what did not")]], (v) => setX({ via: v as "nat" | "direct" }))}</Cond>}
                    {gws.length > 0 && <FormRow label={t("Gateway")} htmlFor="r-gw"><select id="r-gw" className={fieldClass} value={f.gateway} onChange={(e) => set({ gateway: e.target.value })}><option value="">{t("Default route")}</option>{gws.map((g) => <option key={g}>{g}</option>)}</select></FormRow>}
                    {f.direction !== "Outbound" && <Cond id="c-mac" label={t("Source MAC address")} on={x.mac !== undefined} add={() => setX({ mac: [] })} remove={() => setX({ mac: undefined })} hint={t("Only works for equipment on the same network as the gateway; behind another router, the MAC is the router's.")}><TokenInput id="r-mac" kind="mac" book={obj} label={t("Source MAC address")} placeholder="00:1a:2b:3c:4d:5e" value={x.mac ?? []} onChange={(v) => setX({ mac: v })} /></Cond>}
                    {f.direction !== "Outbound" && <ListField id="r-mac-list" label={t("MAC list")} kind="mac" book={obj} value={x.mac ?? []} onChange={(v) => setX({ mac: v.length ? v : undefined })} />}
                  </FormSection>
                  <FormSection title={t("Packet")}>
                    {f.protocol === "ICMP" && <Cond id="c-icmp" label={t("ICMP type")} on={!!x.icmp} add={() => setX({ icmp: "echo-request" })} remove={() => setX({ icmp: undefined })} hint={t("For example, allow only ping.")}>{pick(t("ICMP type"), x.icmp ?? "", ICMP.map(([v, l]) => [v, t(l)] as const), (v) => setX({ icmp: v }))}</Cond>}
                    <Cond id="c-dscp" label="DSCP (TOS)" on={x.dscp !== undefined} add={() => setX({ dscp: "46" })} remove={() => setX({ dscp: undefined })} hint={t("Priority mark placed by phones and switches. Voice usually uses EF.")}>{pick("DSCP", x.dscp ?? "", [...DSCP.map(([n, l]) => [String(n), l] as const), ...(DSCP.some(([n]) => String(n) === x.dscp) ? [] : [[x.dscp ?? "", x.dscp ?? ""] as const])], (v) => setX({ dscp: v }))}</Cond>
                    <Cond id="c-ttl" label="TTL" on={!!x.ttl} add={() => setX({ ttl: ["lt", "10"] })} remove={() => setX({ ttl: undefined })} hint={t("Remaining hops of the packet when it reaches the gateway.")}><div className="flex gap-2">{pick(t("Comparison"), x.ttl?.[0] ?? "lt", Object.entries(TTL_OP).map(([k, l]) => [k, t(l)] as const), (v) => setX({ ttl: [v as keyof typeof TTL_OP, x.ttl?.[1] ?? ""] }))}{num("TTL", x.ttl?.[1] ?? "", (v) => setX({ ttl: [x.ttl?.[0] ?? "lt", v] }))}</div></Cond>
                    <Cond id="c-len" label={t("Packet size")} on={!!x.len} add={() => setX({ len: ["0", "1500"] })} remove={() => setX({ len: undefined })} hint={t("In bytes. Looks at the first packet of the connection, which is usually small.")}>{span("len")}</Cond>
                    {f.protocol === "TCP" && <Cond id="c-mss" label="TCP MSS" on={!!x.mss} add={() => setX({ mss: ["0", "535"] })} remove={() => setX({ mss: undefined })} hint={t("Segment size announced when the connection opens. Very low values are typical of attack tools.")}>{span("mss")}</Cond>}
                    <Cond id="c-opt" label={t("IP option")} on={!!x.opt} add={() => setX({ opt: "lsrr" })} remove={() => setX({ opt: undefined })} hint={t("Source routing is not used by normal programs and is worth blocking.")}>{pick(t("IP option"), x.opt ?? "", OPTS.map(([v, l]) => [v, t(l)] as const), (v) => setX({ opt: v }))}</Cond>
                  </FormSection>
                </>}
                {tab === "limits" && <>
                  <p className="px-5 py-3 text-[13px] text-muted-foreground">{f.action === "Allow" ? t("In a rule that allows, the limit is the ceiling: what goes over it moves on to the next rules and, if none allows, is dropped.") : t("In a rule that blocks, only what goes over the limit is blocked: the rest moves on to the next rules.")}</p>
                  <FormSection title={t("Limits")}>
                    <Cond id="c-rate" label={t("New connections")} on={!!x.rate} add={() => setX({ rate: { n: "10", per: "second", burst: "20", by: "src" } })} remove={() => setX({ rate: undefined })} hint={t("The initial burst is how many can open at once before the rate starts to count.")}>{x.rate && <div className="grid gap-2 sm:grid-cols-2"><label className="grid gap-1 text-[13px]">{t("Quantity")}{num(t("Quantity"), x.rate.n, (v) => setX({ rate: { ...x.rate!, n: v } }))}</label><label className="grid gap-1 text-[13px]">{t("Period")}{pick(t("Period"), x.rate.per, Object.entries(PER).map(([k, l]) => [k, t(l)] as const), (v) => setX({ rate: { ...x.rate!, per: v as keyof typeof PER } }))}</label><label className="grid gap-1 text-[13px]">{t("Initial burst")}{num(t("Initial burst"), x.rate.burst, (v) => setX({ rate: { ...x.rate!, burst: v } }))}</label><label className="grid gap-1 text-[13px]">{t("Counted")}{pick(t("Counted"), x.rate.by, Object.entries(BY).map(([k, l]) => [k, t(l)] as const), (v) => setX({ rate: { ...x.rate!, by: v as keyof typeof BY } }))}</label></div>}</Cond>
                    <Cond id="c-conns" label={t("Simultaneous connections")} on={!!x.conns} add={() => setX({ conns: ["100", "32"] })} remove={() => setX({ conns: undefined })} hint={t("Counts open connections of each source. A branch behind NAT counts as a single address.")}>{x.conns && <div className="grid gap-2 sm:grid-cols-2"><label className="grid gap-1 text-[13px]">{t("Quantity")}{num(t("Quantity"), x.conns[0], (v) => setX({ conns: [v, x.conns![1]] }))}</label><label className="grid gap-1 text-[13px]">{t("Counted")}{pick(t("Counted"), x.conns[1], [["32", t("per source address")], ["24", t("per /24 network")], ["16", t("per /16 network")], ...(["32", "24", "16"].includes(x.conns[1]) ? [] : [[x.conns[1], `/${x.conns[1]}`] as const])], (v) => setX({ conns: [x.conns![0], v] }))}</label></div>}</Cond>
                  </FormSection>
                  <FormSection title={t("Schedule")}>
                    <Cond id="c-time" label={t("Days and times")} on={!!x.time} add={() => setX({ time: { from: "08:00", to: "18:00", days: [1, 2, 3, 4, 5] } })} remove={() => setX({ time: undefined })} hint={x.time && x.time.to < x.time.from ? t("Brasília time. Crosses midnight: ends the day after each day chosen. Connections already open are not cut at the end.") : t("Brasília time. Applies to new connections: those already open are not cut at the end.")}>{x.time && <div className="space-y-3">
                      <div className="flex flex-wrap gap-1.5" role="group" aria-label={t("Days")}>{DAYS.map((d, i) => { const on = x.time!.days.includes(i); return <button key={d} type="button" aria-pressed={on} onClick={() => setX({ time: { ...x.time!, days: on ? x.time!.days.filter((y) => y !== i) : [...x.time!.days, i] } })} className={`h-9 min-w-11 rounded-md border px-2 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary ${on ? "border-primary bg-primary text-primary-foreground" : "border-input text-muted-foreground hover:bg-accent"}`}>{t(d)}</button>; })}</div>
                      <div className="flex items-center gap-2"><Input type="time" aria-label={t("Start")} className={text} value={x.time.from} onChange={(e) => setX({ time: { ...x.time!, from: e.target.value } })} /><span className="text-sm text-muted-foreground">{t("to")}</span><Input type="time" aria-label={t("End")} className={text} value={x.time.to} onChange={(e) => setX({ time: { ...x.time!, to: e.target.value } })} /></div></div>}</Cond>
                  </FormSection>
                </>}
                {tab === "action" && <>
                  <FormSection title={t("What to do")}>
                    <div role="radiogroup" aria-label={t("Action")} className="space-y-1 px-5 py-2">{(["Allow", "Deny", "Drop"] as const).map((a) => { const I = ACT[a].icon; return <label key={a} className={`flex cursor-pointer items-start gap-3 rounded-md px-3 py-2.5 ${f.action === a ? "bg-accent" : "hover:bg-accent/50"}`}><input type="radio" name="action" className="mt-1 h-4 w-4 accent-blue-600" checked={f.action === a} onChange={() => set({ action: a })} /><span className="min-w-0"><span className={`flex items-center gap-1.5 text-sm font-medium ${ACT[a].tone}`}><I className="h-4 w-4" aria-hidden="true" />{t(ACTION[a])}</span><span className="block text-[13px] text-muted-foreground">{t(ACT[a].about)}</span></span></label>; })}</div>
                  </FormSection>
                  <FormSection title={t("Features")}>
                    <FormRow label={t("Log")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={f.log} onChange={(e) => set({ log: e.target.checked })} />{t("Log matching traffic")}</label></FormRow>
                    {f.direction === "Both" && f.action === "Allow" && <FormRow label="NAT" hint={t("Needed for the internal network to reach the internet. Choose the WAN zone as destination.")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={f.nat} onChange={(e) => set({ nat: e.target.checked })} />{t("Hide the source behind the outgoing interface (masquerade)")}</label></FormRow>}
                  </FormSection>
                </>}
                {tab === "stats" && <RuleStats id={id} stats={stats} points={points} onReset={async () => { try { await resetCounters(id); await reload(); } catch (e) { setError(errText(e)); } }} />}
              </div>
            </Card>
            <Card className="p-5 xl:sticky xl:top-4"><h2 className="mb-2 text-xs text-muted-foreground">{t("What this rule does")}</h2>{words()}<ReplayPanel key={JSON.stringify(f)} change={changed} /></Card>
          </div>
          <div className="sticky bottom-0 mt-4 flex gap-2 border-t border-border bg-background py-3"><Button type="submit" disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button><Button variant="ghost" asChild><Link href="/firewall/rules">{t("Cancel")}</Link></Button></div>
        </form>
      )}
    </div>
  );
}
