"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader } from "@/components/crud";
import { fmtTime } from "@/components/IpsGroup";
import { IpsAlert, IpsSettings, SEVERITY_CLASS, errText, ipsAlerts, ipsOverview, ipsSave } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Row = { sid: number; name: string; type: string; severity: string; count: number; last: string };
const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

// Assinaturas que dispararam recentemente, agrupadas por SID, com desativação individual (disabled_sids do Suricata).
export default function SignaturesPage() {
  const { t, locale } = useI18n();
  const [settings, setSettings] = useState<IpsSettings | null>(null);
  const [alerts, setAlerts] = useState<IpsAlert[]>([]);
  const [q, setQ] = useState("");
  const [sidInput, setSidInput] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState<number | "add" | null>(null);

  const load = useCallback(async () => {
    try {
      const [o, a] = await Promise.all([ipsOverview(), ipsAlerts(500)]);
      setSettings(o.settings); setAlerts(a); setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const rows = useMemo(() => {
    const m = new Map<number, Row>();
    for (const a of alerts) {
      if (a.signature_id == null) continue;
      const r = m.get(a.signature_id);
      if (r) { r.count++; if (a.timestamp > r.last) r.last = a.timestamp; }
      else m.set(a.signature_id, { sid: a.signature_id, name: a.threat_name, type: a.threat_type, severity: a.severity, count: 1, last: a.timestamp });
    }
    const f = q.trim().toLowerCase();
    return Array.from(m.values())
      .filter((r) => !f || r.name.toLowerCase().includes(f) || String(r.sid).includes(f) || r.type.toLowerCase().includes(f))
      .sort((x, y) => (RANK[x.severity] ?? 9) - (RANK[y.severity] ?? 9) || y.count - x.count);
  }, [alerts, q]);
  const names = useMemo(() => { const m = new Map<number, string>(); alerts.forEach((a) => a.signature_id != null && m.set(a.signature_id, a.threat_name)); return m; }, [alerts]);
  const off = settings?.disabled_sids ?? [];

  const setSids = async (sids: number[], key: number | "add", msg: string) => {
    setBusy(key); setError(""); setNotice("");
    try { const s = await ipsSave({ disabled_sids: sids }); setSettings(s); setNotice(msg); }
    catch (e) { setError(errText(e)); } finally { setBusy(null); }
  };
  const disable = (sid: number) => setSids(Array.from(new Set([...off, sid])).sort((a, b) => a - b), sid, t("Signature {sid} disabled. Generate the files and apply them on the gateway.", { sid }));
  const enable = (sid: number) => setSids(off.filter((x) => x !== sid), sid, t("Signature {sid} re-enabled. Generate the files and apply them on the gateway.", { sid }));
  const addManual = () => {
    const sid = Number(sidInput.trim());
    if (!Number.isInteger(sid) || sid <= 0) { setError(t("Enter a valid SID (positive whole number).")); return; }
    setSidInput("");
    disable(sid);
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("Signatures")} subtitle={t("Signatures that fired recently, grouped by SID. Disable the ones that generate false positives.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 pb-2">
          <CardTitle className="text-base">{t("Signatures that fired")} <span className="font-normal text-muted-foreground">· {rows.length}</span></CardTitle>
          <div className="relative w-full max-w-xs"><Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input id="sig-q" className="pl-9" placeholder={t("Search by name, SID or type")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Search by name, SID or type")} /></div>
        </CardHeader>
        <CardContent>
          {rows.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">{alerts.length ? t("No signature matches the search.") : t("No alerts recorded yet.")}</p>
          ) : (
            <div className="relative overflow-x-auto">
              <table className="w-full text-sm">
                <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="py-2 pr-3 font-medium">SID</th><th className="py-2 pr-3 font-medium">{t("Signature")}</th><th className="py-2 pr-3 font-medium">{t("Severity")}</th><th className="py-2 pr-3 text-right font-medium">{t("Alerts")}</th><th className="py-2 pr-3 font-medium">{t("Last seen")}</th><th className="py-2 font-medium"><span className="sr-only">{t("Action")}</span></th></tr></thead>
                <tbody>
                  {rows.map((r) => {
                    const isOff = off.includes(r.sid);
                    return (
                      <tr key={r.sid} className={`border-b border-border/60 last:border-0 ${isOff ? "opacity-60" : ""}`}>
                        <td className="py-2 pr-3 font-mono text-xs tabular-nums">{r.sid}</td>
                        <td className="py-2 pr-3"><p>{r.name}</p><p className="text-xs text-muted-foreground">{r.type}</p></td>
                        <td className="py-2 pr-3"><span className={`rounded px-1.5 py-0.5 text-xs font-medium ${SEVERITY_CLASS[r.severity] ?? ""}`}>{t(r.severity)}</span></td>
                        <td className="py-2 pr-3 text-right tabular-nums">{r.count}</td>
                        <td className="whitespace-nowrap py-2 pr-3 tabular-nums text-muted-foreground">{fmtTime(r.last, locale)}</td>
                        <td className="py-2 text-right">
                          {isOff
                            ? <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => enable(r.sid)}>{t("Re-enable")}</Button>
                            : <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => disable(r.sid)}>{t("Disable")}</Button>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Disabled signatures")} <span className="font-normal text-muted-foreground">· {off.length}</span></CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <div className="flex max-w-md gap-2">
            <Input id="sig-add" inputMode="numeric" placeholder={t("SID, e.g. 2013028")} value={sidInput} onChange={(e) => setSidInput(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addManual()} aria-label={t("SID to disable")} />
            <Button variant="outline" onClick={addManual} disabled={!sidInput.trim() || busy !== null}>{t("Disable")}</Button>
          </div>
          {off.length === 0 ? <p className="text-sm text-muted-foreground">{t("No signature is disabled.")}</p> : (
            <ul className="divide-y divide-border rounded-md border border-border">
              {off.map((sid) => (
                <li key={sid} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
                  <span className="min-w-0"><span className="font-mono tabular-nums">{sid}</span>{names.get(sid) && <span className="ml-2 text-muted-foreground">{names.get(sid)}</span>}</span>
                  <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => enable(sid)}>{t("Re-enable")}</Button>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
