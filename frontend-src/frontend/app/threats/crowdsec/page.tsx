"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { errText, lines } from "@/lib/engines";
import { flag } from "@/lib/intel";
import { inSpec } from "@/lib/policy";
import { useI18n } from "@/lib/i18n";

type Cfg = { enabled: boolean; ips: boolean; hours: number; except: string[]; bans: string[] };
type Alert = { at: string; scenario: string; ip: string; events: number; ban: number | null };
type Source = { src: string; inn: number; cut: number; ids: number; first: number; last: number; ports: number[]; rules: string[]; cc: string | null; org: string | null; verdict: "except" | "manual" | "listed" | null };
type Data = { state: { installed: boolean; running: boolean; bouncer: boolean; at: string; blocked: number; dropped: [number, number]; alerts: Alert[] } | null; sources: Source[] | null };
type View = "all" | "in" | "cut" | "alert";

const okNet = (s: string) => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(s); return !!m && m.slice(1, 5).every((x) => Number(x) < 256) && (m[5] === undefined || (Number(m[5]) >= 8 && Number(m[5]) <= 32)); };
const net24 = (ip: string) => ip.replace(/\.\d+$/, ".0/24");
const get = async <T,>(url: string): Promise<T> => { const r = await fetch(url, { cache: "no-store" }); const j = await r.json().catch(() => null); if (!r.ok) throw new Error(j?.error ?? `HTTP ${r.status}`); return j as T; };
const PAGE = 25;

export default function CrowdSecPage() {
  const { t, locale } = useI18n();
  const [saved, setSaved] = useState<Cfg | null>(null);
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [exc, setExc] = useState(""); const [bans, setBans] = useState("");
  const [d, setD] = useState<Data | null>(null);
  const [error, setError] = useState("");
  const [view, setView] = useState<View>("all"); const [shown, setShown] = useState(PAGE); const [moreAlerts, setMoreAlerts] = useState(false);
  const [ip, setIp] = useState(""); const [found, setFound] = useState<Source | null>(null); const [findErr, setFindErr] = useState("");
  const [ask, setAsk] = useState(""); const [sure, setSure] = useState(false);
  const quick = useApply("crowdsec-apply"); const form = useApply("crowdsec-apply");
  const busy = quick.busy || form.busy;

  const load = useCallback(() => get<Data>(`/intel/crowdsec?locale=${locale}`).then((x) => { setD(x); setError(""); }).catch((e) => setError(errText(e))), [locale]);
  const fill = (c: Cfg) => { setSaved(c); setCfg(c); setExc(c.except.join("\n")); setBans(c.bans.join("\n")); };
  useEffect(() => { load(); const i = setInterval(load, 60_000); return () => clearInterval(i); }, [load]);
  useEffect(() => { get<Cfg>("/intel/settings/crowdsec").then(fill).catch((e) => setError(errText(e))); }, []);

  const find = async (a = ip.trim()) => { setFindErr(""); setFound(null); if (!okNet(a) || a.includes("/")) { setFindErr(t("Enter a valid IPv4 address.")); return; } try { setFound(await get<Source>(`/intel/crowdsec?locale=${locale}&ip=${a}`)); } catch (e) { setFindErr(t(errText(e))); } };
  // ação rápida: muda só este endereço na política em vigor; o que estiver sendo editado no formulário continua lá
  const change = async (target: string, to: "except" | "manual" | "none") => {
    if (!saved) return; setAsk("");
    const move = (c: { except: string[]; bans: string[] }) => ({ except: to === "except" ? [...c.except.filter((x) => x !== target), target] : c.except.filter((x) => x !== target), bans: to === "manual" ? [...c.bans.filter((x) => x !== target), target] : c.bans.filter((x) => x !== target) });
    const next = { ...saved, ...move(saved) }; const draft = move({ except: lines(exc), bans: lines(bans) });
    let stored = false;
    await quick.apply(async () => { await putJson("/intel/settings/crowdsec", next); stored = true; });
    if (stored) { setSaved(next); setExc(draft.except.join("\n")); setBans(draft.bans.join("\n")); }
    await load(); if (found) find(found.src);
  };

  const fe = lines(exc), fb = lines(bans);
  const bad = [...fe, ...fb].filter((x) => !okNet(x));
  const newly = fb.filter((x) => !saved?.bans.includes(x));
  const lost = (d?.sources ?? []).filter((s) => s.inn > 0 && s.verdict === null && newly.some((n) => okNet(n) && inSpec(s.src, n)) && !fe.some((n) => okNet(n) && inSpec(s.src, n)));
  const save = async () => {
    if (!cfg) return; if (cfg.enabled && lost.length && !sure) { setSure(true); return; }
    setSure(false); const next = { ...cfg, except: fe, bans: fb }; let stored: Cfg | null = null;
    await form.apply(async () => { stored = await putJson("/intel/settings/crowdsec", next); }); if (stored) fill(stored); load();
  };

  const n = (x: number) => x.toLocaleString(locale);
  const when = (x: number | string) => (x ? new Date(x).toLocaleString(locale, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—");
  const left = (s: number) => (s >= 3600 ? `${Math.floor(s / 3600)} h` : `${Math.max(1, Math.round(s / 60))} min`);
  const st = d?.state, on = !!(st?.running && st.bouncer);
  const all = useMemo(() => d?.sources ?? [], [d]);
  const list = all.filter((s) => view === "all" || (view === "in" ? s.inn > 0 && s.verdict !== "listed" && s.verdict !== "manual" : view === "cut" ? s.cut > 0 : s.ids > 0));
  // varredura repartida: cada endereço bate pouco para não chamar atenção, mas a rede inteira aparece
  const nets = useMemo(() => { const m = new Map<string, Source[]>(); for (const s of all) m.set(net24(s.src), [...(m.get(net24(s.src)) ?? []), s]); return Array.from(m.entries()).filter(([, l]) => l.length >= 3).sort((a, b) => b[1].length - a[1].length); }, [all]);
  const rule = (r: string) => (r === "crowdsec" ? "CrowdSec" : r === "geo" ? t("Blocked country") : r === "dos" ? t("DoS limit") : r === "default" ? t("Default policy") : r.startsWith("threat_") ? t("List: {n}", { n: r.slice(7).replace(/_/g, " ") }) : `#${r}`);

  const RED = "font-medium text-rose-700 dark:text-rose-400", GREEN = "text-emerald-700 dark:text-emerald-400";
  const verdict = (s: Source) => s.verdict === "except" ? <span className={GREEN}>{t("Exception: always accepted")}</span> : s.verdict === "manual" ? <span className={RED}>{t("Blocked by you")}</span> : s.verdict === "listed" ? <span className={RED}>{t("Blocked by CrowdSec")}</span>
    : s.rules.some((r) => r.startsWith("threat_")) ? <span className={RED}>{t("Blocked by another list")}</span> : s.inn > 0 ? <span className={GREEN}>{t("Gets in")}</span> : <span className="text-muted-foreground">{t("Not on the list")}</span>;
  const actions = (target: string, v: Source["verdict"], covered = false) => {
    const own = saved?.except.includes(target) || saved?.bans.includes(target);
    if (ask === target) return <span className="flex flex-wrap items-center gap-2"><Button size="sm" variant="destructive" className="h-8" disabled={busy} onClick={() => change(target, "manual")}>{t("Confirm block")}</Button><Button size="sm" variant="outline" className="h-8" onClick={() => setAsk("")}>{t("Cancel")}</Button></span>;
    return <span className="flex flex-wrap gap-2">
      {own && <Button size="sm" variant="outline" className="h-8" disabled={busy} onClick={() => change(target, "none")}>{t(v === "except" ? "Remove exception" : "Unblock")}</Button>}
      {(v === "listed" || (v === "manual" && !own)) && <Button size="sm" variant="outline" className="h-8" disabled={busy} onClick={() => change(target, "except")}>{t("Always accept")}</Button>}
      {v === null && covered && <span className={RED}>{t("Already blocked")}</span>}
      {v === null && !covered && <Button size="sm" variant="outline" className="h-8" disabled={busy || !on} onClick={() => setAsk(target)}>{t("Block")}</Button>}
    </span>;
  };
  const th = (l: string) => <th key={l} className="px-4 py-2.5 font-medium">{l}</th>;
  const place = (s: Source) => <>{s.cc && <span aria-hidden="true">{flag(s.cc)} </span>}{s.cc ?? "—"}</>;

  return (
    <div className="space-y-5">
      <PageHeader title="CrowdSec" subtitle={t("Blocks, at the internet entrance, addresses that attacked other networks and the ones that attack this one.")} />
      <Alerts error={error} />
      <p className="flex flex-wrap items-center gap-2 text-sm"><span className={`h-2.5 w-2.5 rounded-full ${!d ? "bg-slate-400" : on ? "bg-emerald-500" : saved?.enabled ? "bg-rose-500" : "bg-slate-400"}`} aria-hidden="true" />
        {!d ? t("Loading…") : on ? t("Active. State from {at}.", { at: when(st!.at) }) : !st?.installed ? t("CrowdSec is not installed on this gateway.") : saved?.enabled ? t("Stopped with an error: nothing is being blocked by CrowdSec. Save and apply to start it again.") : t("Off: nothing is blocked by CrowdSec.")}</p>

      {st && <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border lg:grid-cols-4">
        {([[t("Addresses on the block list"), n(st.blocked)], [t("Packets dropped since the last start"), n(st.dropped[0])], [t("Sources blocked in 7 days"), d?.sources ? n(all.filter((s) => s.cut > 0).length) : "—"], [t("Sources that got in, in 7 days"), d?.sources ? n(all.filter((s) => s.inn > 0).length) : "—"]] as const).map(([l, v]) => <div key={l} className="bg-card p-4"><dt className="text-[13px] text-muted-foreground">{l}</dt><dd className="mt-1 text-2xl font-semibold tabular-nums">{v}</dd></div>)}
      </dl>}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-base">{t("Is someone blocked?")}</CardTitle><p className="text-sm text-muted-foreground">{t("Enter the public address of whoever complained. The answer covers CrowdSec and what the firewall logged in 7 days.")}</p></CardHeader>
        <CardContent className="space-y-4">
          <form className="flex flex-wrap items-center gap-2" onSubmit={(e) => { e.preventDefault(); find(); }}>
            <Input className="w-full text-base sm:w-56 sm:text-sm" inputMode="decimal" value={ip} onChange={(e) => setIp(e.target.value)} aria-label={t("Public address")} placeholder="203.0.113.10" aria-invalid={!!findErr} /><Button type="submit" variant="outline">{t("Check")}</Button>
          </form>
          {findErr && <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">{findErr}</p>}
          {found && <div role="status" className="space-y-2 text-sm"><p className="flex flex-wrap items-center gap-x-3 gap-y-2"><strong className="tabular-nums">{found.src}</strong>{verdict(found)}<span className="text-muted-foreground">{place(found)} · {found.org ?? t("Unknown")}</span>{actions(found.src, found.verdict)}</p>
            <p className="text-muted-foreground">{found.last ? t("{a} connections accepted and {b} blocked in 7 days. Last one: {at}.", { a: n(found.inn), b: n(found.cut), at: when(found.last) }) : t("No attempt from this address in 7 days.")}{found.rules.length > 0 && ` ${t("Blocked by")}: ${found.rules.map(rule).join(", ")}.`}</p></div>}
          {quick.note}
        </CardContent>
      </Card>

      {nets.length > 0 && <Card>
        <CardHeader className="pb-3"><CardTitle className="text-base">{t("Networks attacking together")}</CardTitle><p className="text-sm text-muted-foreground">{t("Three or more addresses of the same network in 7 days. Each one tries little so as not to be noticed. Mobile carriers can also show up here: check the provider before blocking.")}</p></CardHeader>
        <CardContent className="p-0"><table className="w-full text-sm">
          <thead><tr className="border-y border-border text-left text-xs text-muted-foreground">{[t("Network"), t("Provider"), t("Addresses"), t("Ports"), t("Got in"), t("Blocked"), t("Action")].map(th)}</tr></thead>
          <tbody className="divide-y divide-border">{nets.slice(0, 15).map(([net, l]) => { const v: Source["verdict"] = saved?.bans.includes(net) ? "manual" : saved?.except.includes(net) ? "except" : null; return <tr key={net}>
            <td className="px-4 py-2 tabular-nums">{net}</td><td className="px-4 py-2 text-muted-foreground">{place(l[0])} · {l[0].org ?? t("Unknown")}</td><td className="px-4 py-2 tabular-nums">{l.length}</td><td className="px-4 py-2 tabular-nums">{Array.from(new Set(l.flatMap((s) => s.ports))).sort((a, b) => a - b).slice(0, 10).join(", ")}</td><td className="px-4 py-2 tabular-nums">{n(l.reduce((a, s) => a + s.inn, 0))}</td><td className="px-4 py-2 tabular-nums">{n(l.reduce((a, s) => a + s.cut, 0))}</td>
            <td className="px-4 py-2">{actions(net, v, l.every((s) => s.verdict === "listed" || s.verdict === "manual"))}</td></tr>; })}</tbody>
        </table></CardContent>
      </Card>}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-base">{t("Who came to the door (7 days)")}</CardTitle>
          <div role="group" aria-label={t("Filter")} className="flex flex-wrap gap-2 pt-1">{([["all", "All"], ["in", "Got in and still gets in"], ["cut", "Was blocked"], ["alert", "With IPS alert"]] as const).map(([v, l]) => <button key={v} type="button" aria-pressed={view === v} onClick={() => { setView(v); setShown(PAGE); }} className={`min-h-9 rounded-md border px-3 text-[13px] font-medium ${view === v ? "border-blue-600 bg-blue-600 text-white" : "border-border hover:bg-accent"}`}>{t(l)}</button>)}</div></CardHeader>
        <CardContent className="p-0">
          <table className="w-full text-sm">
            <thead><tr className="border-y border-border text-left text-xs text-muted-foreground">{[t("Last attempt"), t("Address"), t("Provider"), t("Ports"), t("Got in"), t("Blocked"), t("IPS alerts"), t("Now"), t("Action")].map(th)}</tr></thead>
            <tbody className="divide-y divide-border">{list.slice(0, shown).map((s) => <tr key={s.src}>
              <td className="whitespace-nowrap px-4 py-2 tabular-nums">{when(s.last)}</td><td className="px-4 py-2 tabular-nums"><Link className="text-blue-700 underline-offset-2 hover:underline dark:text-blue-300" href={`/logs?q=${s.src}`}>{s.src}</Link></td><td className="px-4 py-2 text-muted-foreground">{place(s)} · {s.org ?? t("Unknown")}</td><td className="px-4 py-2 tabular-nums">{s.ports.slice(0, 6).join(", ")}{s.ports.length > 6 ? "…" : ""}</td><td className="px-4 py-2 tabular-nums">{n(s.inn)}</td><td className="px-4 py-2 tabular-nums" title={s.rules.map(rule).join(", ")}>{n(s.cut)}</td><td className="px-4 py-2 tabular-nums">{n(s.ids)}</td><td className="px-4 py-2">{verdict(s)}</td><td className="px-4 py-2">{actions(s.src, s.verdict)}</td></tr>)}</tbody>
          </table>
          {d && !list.length && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{d.sources ? t("Nothing in this filter.") : t("The log database did not answer; there is no list of sources.")}</p>}
          {list.length > shown && <div className="border-t border-border p-3 text-center"><Button variant="outline" size="sm" onClick={() => setShown(shown + 50)}>{t("Show more ({n})", { n: list.length - shown })}</Button></div>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-base">{t("What the engine detected here")}</CardTitle><p className="text-sm text-muted-foreground">{t("Scans of the published ports, password guessing on SSH and IPS alerts read by CrowdSec.")}</p></CardHeader>
        <CardContent className="p-0">
          <table className="w-full text-sm"><thead><tr className="border-y border-border text-left text-xs text-muted-foreground">{[t("Time"), t("Address"), t("Detection"), t("Events"), t("Result")].map(th)}</tr></thead>
            <tbody className="divide-y divide-border">{(st?.alerts ?? []).slice(0, moreAlerts ? 200 : 10).map((a, i) => <tr key={`${a.at}${a.ip}${i}`}><td className="whitespace-nowrap px-4 py-2 tabular-nums">{when(a.at)}</td><td className="px-4 py-2 tabular-nums">{a.ip}</td><td className="px-4 py-2">{a.scenario === "gk/port-scan" ? t("Port scan") : a.scenario?.startsWith("crowdsecurity/suricata") ? t("IPS alert") : a.scenario}</td><td className="px-4 py-2 tabular-nums">{n(a.events)}</td><td className="px-4 py-2">{a.ban === null ? <span className="text-muted-foreground">{t("Only recorded")}</span> : a.ban > 0 ? <span className={RED}>{t("Blocked for another {x}", { x: left(a.ban) })}</span> : <span className="text-muted-foreground">{t("Was blocked, already released")}</span>}</td></tr>)}</tbody></table>
          {st && !st.alerts.length && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{t("No detection recorded.")}</p>}
          {(st?.alerts.length ?? 0) > 10 && !moreAlerts && <div className="border-t border-border p-3 text-center"><Button variant="outline" size="sm" onClick={() => setMoreAlerts(true)}>{t("Show more ({n})", { n: st!.alerts.length - 10 })}</Button></div>}
        </CardContent>
      </Card>

      {cfg && <Card>
        <FormSection title={t("Policy")}>
          <FormRow label={t("Status")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={cfg.enabled} onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })} />{t("Block with CrowdSec")}</label></FormRow>
          <FormRow label={t("Block time")} htmlFor="cs-h" hint={t("For whoever is caught attacking this network. The world list has its own validity.")}><span className="flex items-center gap-2 text-sm"><Input id="cs-h" type="number" min={1} max={8760} className="w-24 text-base sm:text-sm" value={cfg.hours || ""} onChange={(e) => setCfg({ ...cfg, hours: Number(e.target.value) })} />{t("hours")}</span></FormRow>
          <FormRow label={t("IPS alerts")} hint={t("Careful: a false alarm blocks a legitimate visitor. Leave it off until the IPS alerts have been reviewed.")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={cfg.ips} onChange={(e) => setCfg({ ...cfg, ips: e.target.checked })} />{t("Severe IPS alerts also block the address")}</label></FormRow>
        </FormSection>
        <FormSection title={t("Addresses")}>
          <FormRow label={t("Addresses always accepted")} htmlFor="cs-exc" hint={t("One IP or network (CIDR) per line. They still go through the firewall rules.")}><textarea id="cs-exc" rows={4} className="w-full rounded-md border border-input bg-background p-2 text-base sm:text-sm" value={exc} onChange={(e) => { setExc(e.target.value); setSure(false); }} /></FormRow>
          <FormRow label={t("Always blocked")} htmlFor="cs-ban" hint={t("One IP or network (CIDR) per line, with no expiry. Only connections coming from the internet are blocked.")}><textarea id="cs-ban" rows={4} className="w-full rounded-md border border-input bg-background p-2 text-base sm:text-sm" value={bans} onChange={(e) => { setBans(e.target.value); setSure(false); }} /></FormRow>
        </FormSection>
        <div className="flex flex-wrap items-center gap-3 border-t border-border px-5 py-4">
          <Button onClick={save} disabled={busy || bad.length > 0 || !(cfg.hours >= 1 && cfg.hours <= 8760)} variant={sure ? "destructive" : "default"}>{sure ? t("Apply anyway") : t("Save and apply")}</Button>
          {bad.length > 0 && <p role="alert" className="text-sm font-medium text-rose-700 dark:text-rose-300">{t("Invalid address: {x}", { x: bad.slice(0, 3).join(", ") })}</p>}
          {sure && <p role="alert" className="text-sm font-medium text-rose-700 dark:text-rose-300">{t("{n} addresses that got in during the last 7 days will be blocked: {x}", { n: lost.length, x: lost.slice(0, 5).map((s) => s.src).join(", ") })}</p>}
          {form.note}
        </div>
      </Card>}
    </div>
  );
}
