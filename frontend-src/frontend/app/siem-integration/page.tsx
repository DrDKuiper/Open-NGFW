"use client";

import { useCallback, useEffect, useState } from "react";
import { Send } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alerts, PageHeader, SwitchButton, fieldClass } from "@/components/crud";
import TaskButton from "@/components/TaskButton";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Syslog = { enabled: boolean; protocol: string; host: string; port: number; format: string; facility: string };
type Integrations = { syslog: Syslog } & Record<string, unknown>;

// Envio dos alertas a um SIEM por syslog. O Open-NGFW 0.1.0 só guarda a configuração e faz o teste; o envio contínuo
// é feito pelo rsyslog do gateway (gk-ngfw-fix siem-apply), que lê o eve.json do Suricata e encaminha os alertas.
export default function SiemPage() {
  const { t } = useI18n();
  const [cfg, setCfg] = useState<Integrations | null>(null);
  const [form, setForm] = useState<Syslog | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try { const c = await http<Integrations>("/integrations"); setCfg(c); setForm(c.syslog); setError(""); } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const valid = (f: Syslog) => f.host.trim() && /^\d+$/.test(String(f.port)) && Number(f.port) >= 1 && Number(f.port) <= 65535;
  const save = async () => {
    if (!cfg || !form) return;
    if (form.enabled && !valid(form)) return setError(t("Fill in a valid server and port."));
    setBusy(true); setError("");
    try { await http("/integrations", { method: "PUT", body: JSON.stringify({ ...cfg, syslog: { ...form, host: form.host.trim(), port: Number(form.port) } }) }); setNotice(t("Saved. Click \"Apply forwarding\" below to start (or stop) sending.")); await load(); }
    catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const test = async () => {
    setBusy(true); setError(""); setNotice("");
    try { await http("/integrations/syslog/test", { method: "POST" }); setNotice(t("Test message sent to the saved server. Check that it arrived in the SIEM.")); }
    catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("SIEM Integration")} subtitle={t("Send the IPS alerts of this gateway to your SIEM or log server by syslog.")} />
      <Alerts error={error} notice={notice} />
      {form && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between gap-3 pb-3"><CardTitle className="text-base">Syslog</CardTitle>
            <SwitchButton on={form.enabled} label={t("Send by syslog")} onClick={() => setForm({ ...form, enabled: !form.enabled })} /></CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-[1fr_120px_120px]">
              <div className="grid gap-1.5"><Label htmlFor="sl-h">{t("Server")}</Label><Input id="sl-h" className="text-base sm:text-sm" placeholder="10.0.3.50" value={form.host} onChange={(e) => setForm({ ...form, host: e.target.value })} /></div>
              <div className="grid gap-1.5"><Label htmlFor="sl-p">{t("Port")}</Label><Input id="sl-p" inputMode="numeric" className="text-base sm:text-sm" value={String(form.port)} onChange={(e) => setForm({ ...form, port: Number(e.target.value.replace(/\D/g, "")) || 0 })} /></div>
              <div className="grid gap-1.5"><Label htmlFor="sl-t">{t("Protocol")}</Label><select id="sl-t" className={`${fieldClass} h-10`} value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value })}><option value="udp">UDP</option><option value="tcp">TCP</option></select></div>
            </div>
            <p className="text-sm text-muted-foreground">{t("What is sent: each Suricata alert as one JSON line (event_type alert), RFC 5424 format, facility local5.")}</p>
            <div className="flex flex-wrap gap-2">
              <Button onClick={save} disabled={busy}>{t("Save")}</Button>
              <Button variant="outline" onClick={test} disabled={busy || !cfg?.syslog.host}><Send className="mr-2 h-4 w-4" />{t("Send test message")}</Button>
            </div>
          </CardContent>
        </Card>
      )}
      <TaskButton id="siem-apply" label="Apply forwarding" busyLabel="Applying…" help="Configures rsyslog on the gateway with the saved settings (or removes the forwarding when syslog is off), validates and restarts it." />
      <p className="text-sm text-muted-foreground">{t("Elasticsearch, Splunk and webhook appear in the Open-NGFW backend but are not sent automatically by version 0.1.0, so they are not offered here. Most SIEMs (Wazuh, Graylog, Splunk, Elastic) accept syslog.")}</p>
    </div>
  );
}
