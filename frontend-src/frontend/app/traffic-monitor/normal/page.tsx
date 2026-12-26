"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { errText } from "@/lib/engines";
import { http } from "@/lib/http";
import type { Path } from "@/lib/logs-db";
import { IDLE_MS, LEARN_DAYS, NEW_MS, PRIVATE, SENSITIVE, drafts, isHost, pathKey } from "@/lib/paths";
import { hole } from "@/lib/lists";
import { writeExtra } from "@/lib/rule-extra";
import { Objects, Rule, Zone, loadObjects, loadRules, loadZones, simulate } from "@/lib/policy";
import { size } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

type View = "all" | "new" | "sensitive" | "blocked" | "idle";
const VIEWS: [View, string][] = [["all", "All paths"], ["new", "New in 24 hours"], ["sensitive", "Sensitive ports"], ["blocked", "Not allowed by the rules here"], ["idle", "No use for 30 days"]];
const MAX_DRAFTS = 40, PAGE = 200;
const th = "px-3 py-2 font-medium first:pl-4", td = "px-3 py-2 first:pl-4";

export default function NormalPage() {
  const { t, locale } = useI18n();
  const [d, setD] = useState<{ since: number; paths: Path[] } | null>(null);
  const [pol, setPol] = useState<{ rules: Rule[]; zones: Zone[]; obj: Objects } | null>(null);
  const [view, setView] = useState<View>("all");
  const [q, setQ] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try {
      const [r, rules, zones, obj] = await Promise.all([fetch("/intel/paths", { cache: "no-store" }), loadRules(), loadZones(), loadObjects()]);
      if (!r.ok) throw new Error(t("The log database did not answer."));
      setD(await r.json()); setPol({ rules, zones, obj }); setError("");
    } catch (e) { setError(errText(e)); }
  }, [t]);
  useEffect(() => { load(); }, [load]);

  const now = Date.now(), ready = d ? d.since + LEARN_DAYS * 86400_000 : 0, learning = !!d && now < ready;
  // o que as regras do gateway fariam com um exemplo real do caminho
  const verdict = useMemo(() => {
    const m = new Map<string, "yes" | "no" | "?">(); if (!d || !pol) return m;
    for (const p of d.paths) {
      const v = simulate({ src: p.ex_a, dst: p.ex_b, protocol: p.proto as "TCP" | "UDP", port: p.port || null }, pol.rules, pol.zones, pol.obj);
      m.set(pathKey(p), !p.port || !v || v.unsure || v.direction === "Inbound" ? "?" : v.action === "Allow" ? "yes" : "no");
    }
    return m;
  }, [d, pol]);
  const term = q.trim().toLowerCase(), host = /^\d{1,3}(\.\d{1,3}){3}$/.test(term);
  const list = useMemo(() => (d?.paths ?? []).filter((p) => {
    if (term && !(host ? p.a === term || p.b === term : `${p.a} ${p.b} ${p.proto} ${p.port}`.toLowerCase().includes(term))) return false;
    return view === "all" || (view === "new" ? now - p.first < NEW_MS : view === "sensitive" ? SENSITIVE.has(p.port) : view === "blocked" ? verdict.get(pathKey(p)) === "no" : now - p.last > IDLE_MS);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }), [d, term, host, view, verdict]);
  const plan = useMemo(() => (host ? drafts(list) : []), [host, list]);
  const n = (v: number) => v.toLocaleString(locale), when = (ms: number) => new Date(ms).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" });
  const place = (s: string) => (s === "internet" ? t("Internet") : s);
  const via = (ip: string) => pol?.zones.find((z) => z.ipv4.some((a) => a.split("/")[0] === ip));

  const create = async () => {
    setAsking(false); setBusy(true); setError(""); setNotice(""); let made = 0;
    try {
      for (const x of plan) {
        const outside = { src: x.a === "internet", dst: x.b === "internet" };
        await http("/rules", { method: "POST", body: JSON.stringify({
          name: `Normal: ${x.a} > ${x.b} ${x.proto}`.slice(0, 80), comment: t("Written from observed traffic. Review before enabling."), enabled: false, action: "Allow", direction: "Both", protocol: x.proto,
          in_interface: null, out_interface: null, source_ip: outside.src ? hole() : x.a, destination_ip: outside.dst ? hole() : x.b, source_invert: outside.src, destination_invert: outside.dst,
          source_port: null, src_port_spec: null, destination_port: null, dst_port_spec: x.ports.join(","), log_traffic: true, nat_enabled: false, rate_limit: null, gateway: null, schedule: writeExtra({ ...(outside.src ? { src: PRIVATE } : {}), ...(outside.dst ? { dst: PRIVATE } : {}) }) }) });
        made++;
      }
      setNotice(t("{n} rules created, all disabled. Review each one and enable it in Rules and policies.", { n: made }));
    } catch (e) { setError(`${t("{n} rules created before the error.", { n: made })} ${errText(e)}`); } finally { setBusy(false); load(); }
  };
  const ruleLink = (p: Path) => `/firewall/rules/new?${new URLSearchParams({ src: p.a === "internet" ? PRIVATE.join(",") : p.a, dst: p.b === "internet" ? PRIVATE.join(",") : p.b, srcInv: p.a === "internet" ? "1" : "", dstInv: p.b === "internet" ? "1" : "", proto: p.proto, port: p.port ? String(p.port) : "" })}`;

  return (
    <div className="space-y-4">
      <PageHeader title={t("What is normal")} subtitle={t("Paths this network usually uses, learned from the border router and from the connections allowed here. Servers appear by address; other machines, by /24 network.")} />
      <Alerts error={error} notice={notice} />
      {!d && !error && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
      {d && <>
        <Card className="p-4 text-sm">{d.since === 0 ? t("Nothing learned yet.") : learning
          ? <><p className="font-medium">{t("Learning until {when}", { when: when(ready) })}</p><p className="mt-1 text-[13px] text-muted-foreground">{t("Until then a new path may just be a routine not seen yet, so it is listed but no notification is sent.")}</p></>
          : <p>{t("Learning finished: new paths can be notified in SIEM & Alerts > Notifications.")}</p>}</Card>
        <div className="flex flex-wrap items-center gap-2">
          <select className={`${fieldClass} !w-auto`} aria-label={t("Show")} value={view} onChange={(e) => setView(e.target.value as View)}>{VIEWS.map(([k, l]) => <option key={k} value={k}>{t(l)}</option>)}</select>
          <Input className="h-9 w-full text-base sm:w-72 sm:text-sm" value={q} onChange={(e) => { setQ(e.target.value); setAsking(false); }} placeholder={t("Address, network or port")} aria-label={t("Address, network or port")} />
          <span className="text-[13px] tabular-nums text-muted-foreground" role="status">{t("{a} of {b} paths", { a: n(list.length), b: n(d.paths.length) })}</span>
        </div>
        {host && plan.length > 0 && <Card className="flex flex-wrap items-center gap-3 p-4 text-sm">
          {plan.length > MAX_DRAFTS ? <p>{t("Too many paths for {ip} to write rules at once: narrow the list.", { ip: term })}</p> : asking
            ? <><p>{t("Create {n} disabled rules? They change nothing until you enable and apply them.", { n: plan.length })}</p><Button size="sm" onClick={create}>{t("Create disabled")}</Button><Button size="sm" variant="outline" onClick={() => setAsking(false)}>{t("Cancel")}</Button></>
            : <><p>{t("The {k} paths listed for {ip} fit in {n} rules.", { k: list.length, ip: term, n: plan.length })}</p><Button size="sm" variant="outline" disabled={busy} onClick={() => setAsking(true)}>{busy ? t("Saving…") : t("Write the rules")}</Button></>}
        </Card>}
        <Card><div className="overflow-x-auto"><table className="w-full min-w-[900px] text-[13px]">
          <thead><tr className="border-b border-border bg-muted/50 text-left text-xs text-muted-foreground">{["Source", "Destination", "Service", "First seen", "Last seen", "Connections", "Volume", "Rules here"].map((h) => <th key={h} className={th}>{t(h)}</th>)}<th className={th}><span className="sr-only">{t("Actions")}</span></th></tr></thead>
          <tbody className="divide-y divide-border tabular-nums">{list.slice(0, PAGE).map((p) => { const v = verdict.get(pathKey(p)), fresh = now - p.first < NEW_MS; return (
            <tr key={pathKey(p)}>
              <td className={`${td} font-mono text-xs`}>{isHost(p.a) ? <button className="underline-offset-2 hover:underline" onClick={() => setQ(p.a)}>{p.a}</button> : place(p.a)}</td>
              <td className={`${td} font-mono text-xs`}>{isHost(p.b) ? <button className="underline-offset-2 hover:underline" onClick={() => setQ(p.b)}>{p.b}</button> : place(p.b)}{via(p.b) && <span className="block font-sans text-muted-foreground">{t("The gateway")}</span>}</td>
              <td className={td}>{p.proto} {p.port || t("other high ports")}{SENSITIVE.has(p.port) && <span className="block text-xs text-amber-700 dark:text-amber-400">{t("Sensitive port")}</span>}</td>
              <td className={td}>{when(p.first)}{fresh && <span className="block text-xs text-blue-700 dark:text-blue-300">{t("New")}</span>}</td>
              <td className={td}>{when(p.last)}</td><td className={td}>{n(p.n)}</td><td className={td}>{p.bytes ? size(p.bytes) : "—"}</td>
              <td className={td}>{v === "yes" ? <span className="text-emerald-700 dark:text-emerald-400">{t("Would allow")}</span> : v === "no" ? <span className="text-rose-700 dark:text-rose-400">{t("Would block")}</span> : <span className="text-muted-foreground">—</span>}</td>
              <td className={`${td} text-right`}>{v === "no" && <Link className="whitespace-nowrap text-blue-700 underline underline-offset-2 dark:text-blue-300" href={ruleLink(p)}>{t("Create rule")}</Link>}</td>
            </tr>); })}</tbody></table></div>
          {list.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{t("No path matches.")}</p>}
          {list.length > PAGE && <p className="border-t border-border px-4 py-2 text-xs text-muted-foreground">{t("Showing the {n} most recent. Use the search to see the others.", { n: PAGE })}</p>}
        </Card>
        <p className="text-[13px] text-muted-foreground">{t("“Rules here” says what this gateway would do with the path if it went through it; today most of this traffic crosses only the border router. Machines on the same network talk directly and do not appear.")}</p>
      </>}
    </div>
  );
}
