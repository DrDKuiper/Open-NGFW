"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Download, RefreshCw, Search } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { fmtTime } from "@/components/IpsGroup";
import AlertDetail from "@/components/AlertDetail";
import { IntelTag } from "@/components/IpIntel";
import { useIntel } from "@/lib/intel";
import { IpsAlert, SEVERITY_CLASS, dash, errText, ipsAlerts } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

// Registro de alertas do Suricata (eve.json do gateway), com busca, filtros e exportação CSV.
export default function IpsLogsPage() {
  const { t, locale } = useI18n();
  const [alerts, setAlerts] = useState<IpsAlert[]>([]);
  const [q, setQ] = useState("");
  const [detail, setDetail] = useState<IpsAlert | null>(null);
  const [sev, setSev] = useState("");
  const [act, setAct] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try { setAlerts(await ipsAlerts(500)); setError(""); } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const shown = useMemo(() => {
    const f = q.trim().toLowerCase();
    return alerts.filter((a) =>
      (!sev || a.severity === sev) &&
      (!act || (act === "blocked" ? a.action_taken === "blocked" : a.action_taken !== "blocked")) &&
      (!f || [a.threat_name, a.threat_type, a.src_ip, a.dst_ip, String(a.signature_id ?? "")].some((v) => v.toLowerCase().includes(f))));
  }, [alerts, q, sev, act]);
  const intel = useIntel(useMemo(() => shown.slice(0, 300).flatMap((a) => [a.src_ip, a.dst_ip]), [shown]), { locale });

  const exportCsv = () => {
    const esc = (v: unknown) => {
      const s = String(v ?? "");
      const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const head = ["timestamp", "severity", "signature_id", "signature", "type", "src_ip", "dst_ip", "proto", "action"];
    const body = shown.map((a) => [a.timestamp, a.severity, a.signature_id, a.threat_name, a.threat_type, a.src_ip, a.dst_ip, a.proto, a.action_taken].map(esc).join(","));
    const url = URL.createObjectURL(new Blob([[head.join(","), ...body].join("\n")], { type: "text/csv" }));
    const el = document.createElement("a"); el.href = url; el.download = "ips-alertas.csv"; el.click(); URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("IPS Logs")} subtitle={t("Last {n} alerts from Suricata on this gateway.", { n: 500 })}>
        <Button variant="outline" size="sm" onClick={exportCsv} disabled={!shown.length}><Download className="mr-2 h-3.5 w-3.5" />CSV</Button>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} />

      <div className="flex flex-wrap gap-2">
        <div className="relative w-full max-w-sm"><Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input id="ipslog-q" className="pl-9" placeholder={t("Search signature, IP or SID")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Search signature, IP or SID")} /></div>
        <select id="ipslog-sev" className={`${fieldClass} !w-auto`} value={sev} onChange={(e) => setSev(e.target.value)} aria-label={t("Severity")}>
          <option value="">{t("All severities")}</option>
          {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{t(s)}</option>)}
        </select>
        <select id="ipslog-act" className={`${fieldClass} !w-auto`} value={act} onChange={(e) => setAct(e.target.value)} aria-label={t("Action")}>
          <option value="">{t("All actions")}</option>
          <option value="blocked">{t("blocked")}</option>
          <option value="alert">{t("alert")}</option>
        </select>
      </div>

      <Card><CardContent className="p-0">
        {shown.length === 0 ? (
          <p className="py-10 text-center text-sm text-muted-foreground">{loading ? t("Loading…") : alerts.length ? t("No alert matches the filters.") : t("No alerts recorded yet.")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="px-4 py-2 font-medium">{t("Time")}</th><th className="px-3 py-2 font-medium">{t("Severity")}</th><th className="px-3 py-2 font-medium">{t("Signature")}</th><th className="px-3 py-2 font-medium">{t("Source")}</th><th className="px-3 py-2 font-medium">{t("Destination")}</th><th className="px-3 py-2 font-medium">{t("Protocol")}</th><th className="px-4 py-2 font-medium">{t("Action")}</th></tr></thead>
              <tbody>
                {shown.map((a, i) => (
                  <tr key={i} tabIndex={0} role="button" onClick={() => setDetail(a)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setDetail(a))} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none">
                    <td className="whitespace-nowrap px-4 py-2 tabular-nums text-muted-foreground">{fmtTime(a.timestamp, locale)}</td>
                    <td className="px-3 py-2"><span className={`rounded px-1.5 py-0.5 text-xs font-medium ${SEVERITY_CLASS[a.severity] ?? ""}`}>{t(a.severity)}</span></td>
                    <td className="px-3 py-2"><p>{a.threat_name}</p><p className="text-xs text-muted-foreground">{a.signature_id != null ? `SID ${a.signature_id} · ` : ""}{a.threat_type}</p></td>
                    <td className="px-3 py-2"><span className="font-mono text-xs">{dash(a.src_ip)}</span><IntelTag intel={intel[a.src_ip]} org={false} /></td>
                    <td className="px-3 py-2"><span className="font-mono text-xs">{dash(a.dst_ip)}</span><IntelTag intel={intel[a.dst_ip]} org={false} /></td>
                    <td className="px-3 py-2">{dash(a.proto)}</td>
                    <td className="px-4 py-2">{a.action_taken === "blocked" ? <span className="font-medium text-rose-600 dark:text-rose-400">{t("blocked")}</span> : t("alert")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent></Card>
      <p className="text-xs text-muted-foreground">{t("Showing {a} of {b} alerts.", { a: shown.length, b: alerts.length })}</p>
      <AlertDetail alert={detail} all={alerts} onClose={() => setDetail(null)} onChanged={load} />
    </div>
  );
}
