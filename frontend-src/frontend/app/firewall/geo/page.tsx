"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Search, X } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { COUNTRIES, countryNames } from "@/lib/countries";
import { errText, lines } from "@/lib/engines";
import { flag } from "@/lib/intel";
import { inSpec } from "@/lib/policy";
import { useI18n } from "@/lib/i18n";

type Cfg = { enabled: boolean; mode: "block" | "allow"; countries: string[]; out: boolean; except: string[] };
type Source = { src: string; n: number; last: number; ports: number[]; cc: string | null; org: string | null };
type State = { applied: (Partial<Cfg> & { at?: string; ranges?: number }) | null; base: string | null; available: boolean; sources: Source[] | null };
const plain = (s: string) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();

// Bloqueio por país (geo.py), com a prévia de quem já entrou e deixaria de entrar.
export default function GeoPage() {
  const { t, locale } = useI18n();
  const name = useMemo(() => countryNames(locale), [locale]);
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [exc, setExc] = useState("");
  const [st, setSt] = useState<State | null>(null);
  const [q, setQ] = useState("");
  const [error, setError] = useState("");
  const [sure, setSure] = useState(false);
  const { busy, note, apply } = useApply("geo-apply");

  const loadState = useCallback(() => fetch(`/intel/geo?locale=${locale}`, { cache: "no-store" }).then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); }).then(setSt).catch((e) => setError(errText(e))), [locale]);
  useEffect(() => { loadState(); }, [loadState]);
  useEffect(() => { fetch("/intel/settings/geo", { cache: "no-store" }).then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); }).then((c: Cfg) => { setCfg(c); setExc(c.except.join("\n")); }).catch((e) => setError(errText(e))); }, []);

  const set = (p: Partial<Cfg>) => { setCfg((c) => c && { ...c, ...p }); setSure(false); };
  const toggle = (cc: string) => cfg && set({ countries: cfg.countries.includes(cc) ? cfg.countries.filter((x) => x !== cc) : [...cfg.countries, cc] });
  const all = useMemo(() => COUNTRIES.map((cc) => ({ cc, n: name(cc) })).sort((a, b) => a.n.localeCompare(b.n, locale)), [name, locale]);
  const found = all.filter((c) => !q || plain(c.n).includes(plain(q)) || c.cc.toLowerCase() === q.toLowerCase());
  const exceptions = lines(exc);
  const cut = (s: Source) => !!cfg?.enabled && cfg.countries.length > 0 && !exceptions.some((e) => inSpec(s.src, e)) && (cfg.mode === "block" ? !!s.cc && cfg.countries.includes(s.cc) : !s.cc || !cfg.countries.includes(s.cc));
  const groups = useMemo(() => { const m = new Map<string, Source[]>(); for (const s of st?.sources ?? []) m.set(s.cc ?? "", [...(m.get(s.cc ?? "") ?? []), s]); return Array.from(m.entries()).sort((a, b) => b[1].reduce((x, y) => x + y.n, 0) - a[1].reduce((x, y) => x + y.n, 0)); }, [st]);
  const lost = (st?.sources ?? []).filter(cut);

  const save = async () => {
    if (!cfg) return; if (lost.length && !sure) { setSure(true); return; }
    setSure(false); await apply(() => putJson("/intel/settings/geo", { ...cfg, except: exceptions })); loadState();
  };
  const on = st?.applied?.enabled === true;

  return (
    <div className="space-y-5">
      <PageHeader title={t("Country blocking")} subtitle={t("Allows or blocks connections by the country of the public address, before the firewall rules.")} />
      <Alerts error={error} />
      <p className="flex flex-wrap items-center gap-2 text-sm"><span className={`h-2.5 w-2.5 rounded-full ${on ? "bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" />
        {!st ? t("Loading…") : on ? `${st.applied?.mode === "allow" ? t("In force: only these countries get in") : t("In force: these countries are blocked")}: ${(st.applied?.countries ?? []).map(name).join(", ")}` : t("Off: no connection is blocked by country.")}</p>
      {st && !st.available && <p role="note" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200">{t("The offline country database is not installed.")} <Link className="underline underline-offset-2" href="/network/enrichment">{t("Discovery & enrichment")}</Link></p>}

      {cfg && <Card>
        <FormSection title={t("Policy")}>
          <FormRow label={t("Status")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={cfg.enabled} onChange={(e) => set({ enabled: e.target.checked })} />{t("Country blocking enabled")}</label></FormRow>
          <FormRow label={t("Mode")} hint={t("Applies to new connections that arrive from the internet through the WAN zone.")}><div role="radiogroup" aria-label={t("Mode")} className="space-y-2 sm:pt-2">
            {([["block", "Block the chosen countries"], ["allow", "Let in only the chosen countries"]] as const).map(([v, l]) => <label key={v} className="flex items-center gap-2 text-sm"><input type="radio" name="geo-mode" className="h-4 w-4 accent-blue-600" checked={cfg.mode === v} onChange={() => set({ mode: v })} />{t(l)}</label>)}</div></FormRow>
          {cfg.mode === "block" && <FormRow label={t("Outgoing")} hint={t("Also stops the internal network, the proxy and the gateway from opening connections to these countries. Sites hosted there stop working.")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={cfg.out} onChange={(e) => set({ out: e.target.checked })} />{t("Block outgoing connections too")}</label></FormRow>}
        </FormSection>
        <FormSection title={`${t("Countries")} · ${cfg.countries.length}`}>
          <div className="space-y-3 px-5 pb-2">
            {cfg.countries.length > 0 && <div className="flex flex-wrap gap-1.5">{[...cfg.countries].sort((a, b) => name(a).localeCompare(name(b), locale)).map((cc) => <button key={cc} type="button" onClick={() => toggle(cc)} aria-label={t("Remove {x}", { x: name(cc) })} className="flex min-h-8 items-center gap-1.5 rounded bg-blue-600 px-2 text-[13px] text-white hover:bg-blue-700">{flag(cc)} {name(cc)}<X className="h-3 w-3" aria-hidden="true" /></button>)}</div>}
            <div className="relative max-w-sm"><Search className="pointer-events-none absolute left-2.5 top-3 h-4 w-4 text-muted-foreground" aria-hidden="true" /><Input className="pl-8 text-base sm:text-sm" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("Search country")} aria-label={t("Search country")} /></div>
            <div className="grid max-h-64 grid-cols-1 gap-x-4 overflow-y-auto rounded-md border border-border p-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
              {found.map(({ cc, n }) => <label key={cc} className="flex min-h-9 items-center gap-2 px-1 text-sm"><input type="checkbox" checked={cfg.countries.includes(cc)} onChange={() => toggle(cc)} /><span aria-hidden="true">{flag(cc)}</span><span className="min-w-0 truncate">{n}</span><span className="ml-auto text-xs text-muted-foreground">{cc}</span></label>)}
              {!found.length && <p className="p-2 text-sm text-muted-foreground">{t("No country found.")}</p>}
            </div>
          </div>
        </FormSection>
        <FormSection title={t("Exceptions")}>
          <FormRow label={t("Addresses always accepted")} htmlFor="geo-exc" hint={t("One IP or network (CIDR) per line. They still go through the firewall rules.")}><textarea id="geo-exc" rows={3} className="w-full rounded-md border border-input bg-background p-2 text-base sm:text-sm" value={exc} onChange={(e) => { setExc(e.target.value); setSure(false); }} /></FormRow>
        </FormSection>
        <div className="flex flex-wrap items-center gap-3 border-t border-border px-5 py-4">
          <Button onClick={save} disabled={busy || (cfg.enabled && !cfg.countries.length)} variant={sure ? "destructive" : "default"}>{sure ? t("Apply anyway") : t("Save and apply")}</Button>
          {sure && <p role="alert" className="text-sm font-medium text-rose-700 dark:text-rose-300">{t("{n} addresses that got in during the last 7 days will be blocked. Check the list below.", { n: lost.length })}</p>}
          {cfg.enabled && !cfg.countries.length && <p className="text-sm text-muted-foreground">{t("Choose at least one country.")}</p>}
          {note}
        </div>
      </Card>}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-base">{t("Who got in from outside (last 7 days)")}</CardTitle><p className="text-sm text-muted-foreground">{t("The country comes from an offline database and can be wrong. Check the provider before blocking; if needed, add the address to the exceptions.")}</p></CardHeader>
        <CardContent className="p-0">
          <table className="w-full text-sm">
            <thead><tr className="border-y border-border text-left text-xs text-muted-foreground"><th className="px-4 py-2.5 font-medium">{t("Country")}</th><th className="px-4 py-2.5 font-medium">{t("Address")}</th><th className="px-4 py-2.5 font-medium">{t("Provider")}</th><th className="px-4 py-2.5 font-medium">{t("Ports")}</th><th className="px-4 py-2.5 font-medium">{t("Connections")}</th><th className="px-4 py-2.5 font-medium">{t("With this policy")}</th></tr></thead>
            <tbody className="divide-y divide-border">
              {groups.flatMap(([cc, l]) => l.slice(0, 15).map((s) => <tr key={s.src}>
                <td className="px-4 py-2">{cc ? <>{flag(cc)} {name(cc)}</> : t("Unknown")}</td><td className="px-4 py-2 tabular-nums">{s.src}</td><td className="px-4 py-2 text-muted-foreground">{s.org ?? "—"}</td><td className="px-4 py-2 tabular-nums">{s.ports.join(", ")}</td><td className="px-4 py-2 tabular-nums">{s.n.toLocaleString(locale)}</td>
                <td className="px-4 py-2">{cut(s) ? <span className="flex flex-wrap items-center gap-2 font-medium text-rose-700 dark:text-rose-400">{t("Will be blocked")}<Button size="sm" variant="outline" className="h-8" onClick={() => { setExc([...exceptions, s.src].join("\n")); setSure(false); }}>{t("Always accept")}</Button></span> : <span className="text-emerald-700 dark:text-emerald-400">{t("Gets in")}</span>}</td></tr>))}
            </tbody>
          </table>
          {st && !groups.length && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{st.sources ? t("No connection from outside in the period.") : t("The log database did not answer; there is no preview.")}</p>}
        </CardContent>
      </Card>
    </div>
  );
}
