"use client";

import { useState } from "react";
import { History } from "lucide-react";
import { Button } from "@/components/ui/button";
import { fieldClass } from "@/components/crud";
import { errText } from "@/lib/engines";
import { Change, Past, Replay, Rule, loadObjects, loadRules, loadZones, replay } from "@/lib/policy";
import { useI18n } from "@/lib/i18n";

const GROUPS = [["cut", "Would stop working", "text-rose-700 dark:text-rose-400"], ["opened", "Would start passing", "text-amber-700 dark:text-amber-400"], ["maybe", "Depends on a limit or schedule", "text-muted-foreground"]] as const;

/** Passa as conexões registradas pelas regras de hoje e pelas mudadas; "change" devolve a lista nova ou lança o erro do formulário. */
export default function ReplayPanel({ change }: { change: (rules: Rule[]) => Rule[] | null }) {
  const { t, locale } = useI18n();
  const [days, setDays] = useState(7);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [r, setR] = useState<Replay | null>(null);
  const n = (v: number) => v.toLocaleString(locale);
  const run = async () => {
    setBusy(true); setError(""); setR(null);
    try {
      const [res, rules, zones, obj] = await Promise.all([fetch(`/intel/replay?days=${days}`, { cache: "no-store" }), loadRules(), loadZones(), loadObjects()]);
      if (!res.ok) throw new Error(t("The log database did not answer."));
      const next = change(rules);
      if (next) setR(replay((await res.json()) as Past[], rules, next, zones, obj));
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const conns = (l: Change[]) => l.reduce((a, c) => a + c.n, 0);
  return (
    <section className="mt-5 border-t border-border pt-4" aria-label={t("Test against the past")}>
      <h2 className="text-sm font-semibold">{t("Test against the past")}</h2>
      <p className="mt-1 text-[13px] text-muted-foreground">{t("Runs the connections already logged by this gateway through the changed rules. Nothing is saved or applied.")}</p>
      <div className="mt-3 flex flex-wrap gap-2">
        <select className={`${fieldClass} !w-auto`} aria-label={t("Period")} value={days} onChange={(e) => { setDays(Number(e.target.value)); setR(null); }}>{([[1, "Last 24 hours"], [7, "Last 7 days"], [30, "Last 30 days"]] as const).map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}</select>
        <Button type="button" size="sm" variant="outline" className="h-9" disabled={busy} onClick={run}><History className="mr-1.5 h-3.5 w-3.5" />{busy ? t("Testing…") : t("Test")}</Button>
      </div>
      {error && <p role="alert" className="mt-3 text-sm text-rose-600 dark:text-rose-400">{error}</p>}
      {r && <div role="status" className="mt-3 space-y-3 text-sm">
        {r.total === 0 ? <p>{t("No logged connection in this period.")}</p> : <>
          {!r.cut.length && !r.opened.length && !r.maybe.length && <p className="font-medium text-emerald-700 dark:text-emerald-400">{t("Nothing would change for the connections of this period.")}</p>}
          {GROUPS.map(([k, label, tone]) => r[k].length > 0 && <details key={k} open={k !== "maybe"}>
            <summary className={`cursor-pointer font-medium ${tone}`}>{t(label)}: {n(r[k].length)} {t("paths")}, {n(conns(r[k]))} {t("connections")}</summary>
            <ul className="mt-1.5 max-h-72 space-y-1.5 overflow-y-auto">{r[k].slice(0, 50).map((c, i) => <li key={i} className="border-l-2 border-border pl-2 text-[13px] [overflow-wrap:anywhere]"><span className="font-mono text-xs">{c.src} → {c.dst}</span> · {c.proto}{c.proto !== "ICMP" && ` ${c.dport}`}<span className="block text-xs text-muted-foreground">{n(c.n)} {t("connections")} · {t("last {when}", { when: new Date(c.last).toLocaleString(locale) })}</span></li>)}</ul>
            {r[k].length > 50 && <p className="mt-1 text-xs text-muted-foreground">{t("Showing the 50 most frequent.")}</p>}</details>)}
          <p className="text-xs text-muted-foreground">{t("Checked {c} connections on {p} paths. Today's rules, run the same way, agree with the log in {a}%: the rest is usually from before a rule change.", { c: n(r.conns), p: n(r.total), a: r.agree })} {t("Rules that do not log are not counted.")}</p></>}
      </div>}
    </section>
  );
}
