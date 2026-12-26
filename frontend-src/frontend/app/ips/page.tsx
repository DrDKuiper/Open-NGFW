"use client";

import { useCallback, useEffect, useState } from "react";
import { BellOff, ChevronRight, Loader2, RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import EngineFiles from "@/components/EngineFiles";
import EngineControl from "@/components/EngineControl";
import IdsScope from "@/components/IdsScope";
import AlertDetail from "@/components/AlertDetail";
import { IpsAlert, applyEngines, dash, errText, ipsSave, isDecoderEvent, ipsAlerts } from "@/lib/engines";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

type Settings = {
  enabled: boolean; mode: "ids" | "ips"; queue_num: number; fail_open: boolean; monitored_interfaces: string[]; home_net: string[];
  disabled_categories: string[]; eve_log_path: string; eve_syslog_target: string; ruleset_et_open: boolean; disabled_sids: number[];
};
type Overview = { settings: Settings; categories_available: string[]; engine: { suricata_active: boolean; eve_log_present: boolean } };
type Alert = IpsAlert;
const sev: Record<string, string> = { critical: "bg-rose-500/15 text-rose-600 dark:text-rose-400", high: "bg-rose-500/15 text-rose-600 dark:text-rose-400", medium: "bg-amber-500/15 text-amber-700 dark:text-amber-400", low: "bg-sky-500/15 text-sky-700 dark:text-sky-400" };
const lines = (v: string) => v.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

export default function IpsPage() {
  const { t } = useI18n();
  const [ov, setOv] = useState<Overview | null>(null);
  const [form, setForm] = useState<Settings | null>(null);
  const [home, setHome] = useState("");
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const [detail, setDetail] = useState<Alert | null>(null);
  const [silencing, setSilencing] = useState("");

  const load = useCallback(async () => {
    try {
      const o = await http<Overview>("/ips/overview");
      setOv(o); setForm(o.settings); setHome(o.settings.home_net.join("\n"));
      setAlerts((await ipsAlerts(200)) as Alert[]); setError("");
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const save = async () => {
    if (!form) return;
    setSaving(true); setError(""); setNotice("");
    try {
      const r = await http<Settings>("/ips/settings", { method: "POST", body: JSON.stringify({ ...form, home_net: lines(home) }) });
      setForm(r); setNotice(t("Settings saved. Generate the files and apply them on the gateway.")); await load();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setSaving(false); }
  };
  // ruído: uma assinatura do decodificador dominando os alertas recentes
  const noise = (() => {
    const c = new Map<number, { a: Alert; n: number }>();
    for (const a of alerts) if (isDecoderEvent(a) && a.signature_id != null && !(form?.disabled_sids ?? []).includes(a.signature_id)) { const e = c.get(a.signature_id) ?? { a, n: 0 }; e.n++; c.set(a.signature_id, e); }
    const top = Array.from(c.values()).sort((x, y) => y.n - x.n)[0];
    return top && alerts.length >= 10 && top.n / alerts.length >= 0.3 ? top : null;
  })();
  const silence = async (sid: number) => {
    setError(""); setNotice("");
    try {
      setSilencing(t("Saving…"));
      await ipsSave({ disabled_sids: [...(form?.disabled_sids ?? []), sid] });
      const r = await applyEngines((s) => setSilencing(s === "generate" ? t("Generating the configuration files…") : t("Installing and starting the engine on the gateway (may take a minute)…")));
      if (r.ok) setNotice(t("Signature silenced and applied. New alerts from it stop now.")); else setError(r.summary || t("It failed. Details are in /var/lib/gk-ngfw-fix/log on the gateway."));
      await load();
    } catch (e) { setError(errText(e) === "gk-ngfw-fix" ? t("Could not send the request. Check that gk-ngfw-fix is installed on the gateway.") : errText(e)); }
    finally { setSilencing(""); }
  };
  const visible = alerts.filter((a) => a.signature_id == null || !(form?.disabled_sids ?? []).includes(a.signature_id)).slice(0, 50);

  const toggleCat = (c: string) => form && setForm({ ...form, disabled_categories: form.disabled_categories.includes(c) ? form.disabled_categories.filter((x) => x !== c) : [...form.disabled_categories, c] });

  return (
    <div className="space-y-6">
      <PageHeader title={t("IPS / IDS")} subtitle={t("Intrusion detection and prevention with Suricata.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />
      <EngineControl />

      <div className="grid gap-4 sm:grid-cols-3">
        {[
          [t("Engine (Suricata)"), ov ? (ov.engine.suricata_active ? t("Running") : t("Not running on this server")) : "—"],
          [t("Alert log (eve.json)"), ov ? (ov.engine.eve_log_present ? t("Present") : t("Not found")) : "—"],
          [t("Mode"), form ? (form.enabled ? (form.mode === "ips" ? t("Prevention (inline)") : t("Detection only")) : t("Disabled")) : "—"],
        ].map(([k, v]) => <Card key={k}><CardContent className="p-5"><p className="text-sm text-muted-foreground">{k}</p><p className="mt-1 text-lg font-semibold">{v}</p></CardContent></Card>)}
      </div>

      {ov && form && <IdsScope saved={ov.settings.monitored_interfaces} mode={ov.settings.mode} onChanged={load} />}

      {form && (
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Settings")}</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-4 md:grid-cols-4">
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />{t("IPS enabled")}</label>
              <div className="grid gap-1.5"><Label htmlFor="ips-mode">{t("Mode")}</Label>
                <select id="ips-mode" className={fieldClass} value={form.mode} onChange={(e) => setForm({ ...form, mode: e.target.value as Settings["mode"] })}>
                  <option value="ids">{t("Detection only (IDS)")}</option><option value="ips">{t("Prevention (IPS, inline)")}</option></select></div>
              <div className="grid gap-1.5"><Label htmlFor="ips-q">{t("Queue number")}</Label><Input id="ips-q" inputMode="numeric" value={form.queue_num} onChange={(e) => setForm({ ...form, queue_num: Number(e.target.value.replace(/\D/g, "")) || 0 })} /></div>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.fail_open} onChange={(e) => setForm({ ...form, fail_open: e.target.checked })} />{t("Fail open (let traffic pass if Suricata stops)")}</label>
            </div>
            {form.mode === "ips" && !form.fail_open && <p role="note" className="text-sm text-amber-700 dark:text-amber-300">{t("Fail closed: if Suricata stops, forwarded traffic is dropped.")}</p>}
            <div>
              <div className="grid gap-1.5"><Label htmlFor="ips-home">{t("Protected networks (HOME_NET), one per line")}</Label><textarea id="ips-home" rows={4} className="rounded-md border border-input bg-background p-2 text-sm" value={home} onChange={(e) => setHome(e.target.value)} /></div>
            </div>
            <div>
              <p className="mb-2 text-sm font-medium">{t("Rule categories (Emerging Threats Open)")}</p>
              <div className="grid gap-x-4 gap-y-1.5 sm:grid-cols-2 lg:grid-cols-3">
                {ov?.categories_available.map((c) => (
                  <label key={c} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!form.disabled_categories.includes(c)} onChange={() => toggleCat(c)} />{c.replace("emerging-", "")}</label>
                ))}
              </div>
            </div>
            <div className="flex justify-end"><Button onClick={save} disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button></div>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Recent alerts")}</CardTitle><p className="text-sm text-muted-foreground">{t("Click an alert to see its details.")}</p></CardHeader>
        {noise && (
          <div className="mx-6 mb-3 flex flex-col gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200 sm:flex-row sm:items-center">
            <p className="flex-1">{t("{n} of the last {m} alerts are \"{sig}\" (SID {sid}). It is a Suricata decoder event, not an attack, and it hides the real alerts.", { n: noise.n, m: alerts.length, sig: noise.a.threat_name, sid: noise.a.signature_id ?? "" })}</p>
            <Button className="flex-none" onClick={() => silence(noise.a.signature_id as number)} disabled={!!silencing}>{silencing ? <Loader2 className="mr-2 h-4 w-4 animate-spin motion-reduce:animate-none" /> : <BellOff className="mr-2 h-4 w-4" />}{silencing || t("Silence and apply")}</Button>
          </div>
        )}
        <CardContent className="p-0">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-sm">
              <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
                <th className="px-4 py-2.5 font-medium">{t("Time")}</th><th className="px-3 py-2.5 font-medium">{t("Signature")}</th><th className="px-3 py-2.5 font-medium">{t("Severity")}</th>
                <th className="px-3 py-2.5 font-medium">{t("Source")}</th><th className="px-3 py-2.5 font-medium">{t("Destination")}</th><th className="px-4 py-2.5 font-medium">{t("Action")}</th>
              </tr></thead>
              <tbody className="divide-y divide-border">
                {visible.map((a, i) => (
                  <tr key={i} tabIndex={0} role="button" aria-label={t("Details: {x}", { x: a.threat_name })} onClick={() => setDetail(a)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setDetail(a))} className="cursor-pointer hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none">
                    <td className="whitespace-nowrap px-4 py-2.5 text-muted-foreground">{a.timestamp.replace("T", " ").slice(0, 19)}</td>
                    <td className="max-w-[320px] truncate px-3 py-2.5" title={a.threat_name}>{a.threat_name}</td>
                    <td className="px-3 py-2.5"><Badge variant="outline" className={`border-transparent ${sev[a.severity] ?? ""}`}>{t(a.severity)}</Badge></td>
                    <td className="px-3 py-2.5 tabular-nums">{dash(a.src_ip)}</td><td className="px-3 py-2.5 tabular-nums">{dash(a.dst_ip)}</td>
                    <td className="px-4 py-2.5"><span className="flex items-center justify-between gap-2">{a.action_taken === "blocked" ? <span className="font-medium text-rose-600 dark:text-rose-400">{t("blocked")}</span> : t("alert")}<ChevronRight className="h-4 w-4 text-muted-foreground" aria-hidden="true" /></span></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {visible.length === 0 && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{t("No alerts. The log is empty or Suricata is not running here.")}</p>}
          </div>
        </CardContent>
      </Card>

      <AlertDetail alert={detail} all={alerts} onClose={() => setDetail(null)} onChanged={load} />
      <EngineFiles files={[{ name: "suricata/open-ngfw.yaml", label: "open-ngfw.yaml" }, { name: "suricata/disable.conf", label: "disable.conf" }]} />
    </div>
  );
}
