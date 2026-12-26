"use client";

import { useEffect, useState } from "react";
import { BellOff, CheckCircle2, Loader2, XCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { IpsAlert, SEVERITY_CLASS, applyEngines, dash, errText, fmtTime, ipsOverview, ipsSave, isDecoderEvent } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";
import DetailDialog from "@/components/DetailDialog";

// Detalhe de um alerta do IPS, com "Silenciar esta assinatura" (desativa o SID e reaplica a configuração no gateway).
export default function AlertDetail({ alert, all, onClose, onChanged }: { alert: IpsAlert | null; all: IpsAlert[]; onClose: () => void; onChanged?: () => void }) {
  const { t, locale } = useI18n();
  const [disabled, setDisabled] = useState<number[]>([]);
  const [step, setStep] = useState("");
  const [res, setRes] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => { setRes(null); setStep(""); if (alert) ipsOverview().then((o) => setDisabled(o.settings.disabled_sids)).catch(() => {}); }, [alert]);
  if (!alert) return null;
  const a = alert;
  const same = all.filter((x) => x.signature_id === a.signature_id);
  const sids = a.signature_id;
  const off = sids != null && disabled.includes(sids);

  const toggle = async () => {
    if (sids == null) return;
    setRes(null);
    try {
      setStep(t("Saving…"));
      await ipsSave({ disabled_sids: off ? disabled.filter((x) => x !== sids) : [...disabled, sids] });
      const r = await applyEngines((s) => setStep(s === "generate" ? t("Generating the configuration files…") : t("Installing and starting the engine on the gateway (may take a minute)…")));
      setDisabled(off ? disabled.filter((x) => x !== sids) : [...disabled, sids]);
      setRes({ ok: r.ok, text: r.ok ? (off ? t("Signature re-enabled and applied.") : t("Signature silenced and applied. New alerts from it stop now.")) : r.summary || t("It failed. Details are in /var/lib/gk-ngfw-fix/log on the gateway.") });
      onChanged?.();
    } catch (e) { setRes({ ok: false, text: errText(e) === "gk-ngfw-fix" ? t("Could not send the request. Check that gk-ngfw-fix is installed on the gateway.") : errText(e) }); }
    finally { setStep(""); }
  };

  return (
    <DetailDialog onClose={onClose} title={a.threat_name} source={{ ip: a.src_ip }} destination={{ ip: a.dst_ip }}
      facts={[
        ["Time", <span key="t" className="tabular-nums">{fmtTime(a.timestamp, locale)}</span>],
        ["Severity", <span key="s" className={`rounded px-1.5 py-0.5 text-xs font-medium ${SEVERITY_CLASS[a.severity] ?? ""}`}>{t(a.severity)}</span>],
        ["Action", a.action_taken === "blocked" ? <span key="a" className="text-rose-600 dark:text-rose-400">{t("blocked")}</span> : t("alert only (traffic passed)")],
        ["Protocol", dash(a.proto)], ["SID", a.signature_id != null ? <span key="i" className="font-mono">{a.signature_id}</span> : "—"], ["Category", a.threat_type || "—"],
        ["Occurrences", t("{n} of the last {m} alerts", { n: same.length, m: all.length })],
        ["Signature state", off ? <span key="o" className="text-amber-700 dark:text-amber-400">{t("silenced")}</span> : t("active")],
      ]}>
        {isDecoderEvent(a) && (
          <p className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-3 text-sm text-sky-800 dark:text-sky-300">
            {t("This is not an attack: it is a decoder event from Suricata itself. It reports network frames it cannot decode (here, probably layer-2 traffic from the hypervisor or switch), so there are no IPs. It is safe to silence.")}
          </p>
        )}
        {res && <p role={res.ok ? "status" : "alert"} className={`flex items-start gap-2 text-sm font-medium ${res.ok ? "text-emerald-700 dark:text-emerald-400" : "text-rose-600 dark:text-rose-400"}`}>{res.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 flex-none" /> : <XCircle className="mt-0.5 h-4 w-4 flex-none" />}{res.text}</p>}
        {sids != null && (
          <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
            {step && <span className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />{step}</span>}
            <Button variant={off ? "outline" : "default"} onClick={toggle} disabled={!!step}><BellOff className="mr-2 h-4 w-4" />{off ? t("Re-enable signature") : t("Silence this signature")}</Button>
          </div>
        )}
    </DetailDialog>
  );
}
