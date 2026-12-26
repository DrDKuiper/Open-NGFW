"use client";

import { useRef, useState } from "react";
import { Download, Upload } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader } from "@/components/crud";
import type { CheckRow } from "@/lib/backup-check";
import { errText } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

// Backup/restauração da configuração do Open-NGFW (formato open-ngfw-config-v1). Restaurar só grava no banco do
// Open-NGFW; nada é aplicado à rede do host.
const LABELS: Record<string, string> = {
  firewall_rules: "Firewall rules", nat_rules: "NAT rules", interfaces: "Interfaces and zones", vlans: "VLANs", static_routes: "Static routes",
  gateways: "Gateways", gateway_groups: "Gateway groups", address_objects: "Address objects", service_objects: "Service objects",
  shaper_policies: "Bandwidth control", dns_overrides: "Local DNS records", dhcp_scopes: "DHCP scopes", dhcp_static_leases: "DHCP reservations",
  threat_feeds: "Threat lists", outbound_nat_mode: "Outbound NAT mode", ids_settings: "Intrusion detection", integrations: "Integrations",
  gk_settings: "GateKeeper settings",
};
const some = (l: string[]) => l.slice(0, 5).join(", ") + (l.length > 5 ? ` +${l.length - 5}` : "");

export default function BackupPage() {
  const { t } = useI18n();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [bundle, setBundle] = useState<Record<string, unknown> | null>(null);
  const [fileName, setFileName] = useState("");
  const [confirm, setConfirm] = useState("");
  const [result, setResult] = useState<{ check: CheckRow[] | null; complete: boolean } | null>(null);
  const file = useRef<HTMLInputElement>(null);

  const download = async () => {
    setBusy(true); setError("");
    try {
      const r = await fetch("/intel/backup", { cache: "no-store" });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `HTTP ${r.status}`);
      const b = (await r.json()) as Record<string, unknown>;
      const url = URL.createObjectURL(new Blob([JSON.stringify(b, null, 2)], { type: "application/json" }));
      const a = document.createElement("a"); a.href = url; a.download = `gk-ngfw-${String(b.hostname ?? "gateway")}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "")}.json`; a.click(); URL.revokeObjectURL(url);
      setNotice(t("Backup downloaded."));
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const pick = async (f: File | undefined) => {
    setError(""); setBundle(null); setConfirm("");
    if (!f) return;
    if (f.size > 20 * 1024 * 1024) return setError(t("File too large."));
    try {
      const b = JSON.parse(await f.text()) as Record<string, unknown>;
      if (!["gk-ngfw-backup-v2", "open-ngfw-config-v1"].includes(String(b.format ?? ""))) return setError(t("This is not an Open-NGFW backup (format open-ngfw-config-v1)."));
      setBundle(b); setFileName(f.name);
    } catch { setError(t("The file is not valid JSON.")); }
  };
  const restore = async () => {
    if (!bundle) return;
    setBusy(true); setError(""); setNotice(""); setResult(null);
    try {
      const res = await fetch("/intel/backup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(bundle) });
      const r = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(r.error ?? `HTTP ${res.status}`));
      const check = Array.isArray(r.check) ? (r.check as CheckRow[]) : null;
      setResult({ check, complete: r.complete === true });
      if (r.complete === true) setNotice(t("Everything in the file was restored. Apply it on each screen for it to take effect."));
      else setError(check ? t("Partial restore: part of the file did not come back. See the list below.") : t("The restore finished, but it could not be checked. Review each screen."));
      setBundle(null); setConfirm(""); if (file.current) file.current.value = "";
    }
    catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  const counts = bundle ? [
    ...Object.entries(bundle).filter(([, v]) => Array.isArray(v)).map(([k, v]) => `${k.replace(/_/g, " ")}: ${(v as unknown[]).length}`),
    ...(bundle.gk_settings && typeof bundle.gk_settings === "object" ? [`GateKeeper: ${Object.keys(bundle.gk_settings as Record<string, unknown>).join(", ")}`] : []),
  ] : [];

  return (
    <div className="space-y-6">
      <PageHeader title={t("Backup / Restore")} subtitle={t("Export and import the whole Open-NGFW configuration: rules, NAT, objects, routes, DNS, DHCP, IPS and integrations.")} />
      <Alerts error={error} notice={notice} />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card><CardHeader className="pb-2"><CardTitle className="text-base">{t("Download backup")}</CardTitle></CardHeader><CardContent className="space-y-3 text-sm">
          <p className="text-muted-foreground">{t("A JSON file with the current configuration. It contains VPN keys and notification tokens: keep it in a safe place.")}</p>
          <Button onClick={download} disabled={busy}><Download className="mr-2 h-4 w-4" />{t("Download backup")}</Button>
        </CardContent></Card>
        <Card><CardHeader className="pb-2"><CardTitle className="text-base">{t("Restore")}</CardTitle></CardHeader><CardContent className="space-y-3 text-sm">
          <p className="text-muted-foreground">{t("Zones, lists, VPN and the other GateKeeper settings are replaced by the file's. Firewall and NAT rules only come back if there are none registered. Interfaces, links, bandwidth, local DNS, DHCP, intrusion detection and integrations must be redone by hand. At the end, the panel shows what did not come back. Nothing takes effect until you apply it on each screen.")}</p>
          <input ref={file} type="file" accept="application/json,.json" className="block w-full text-sm file:mr-3 file:rounded-md file:border file:border-border file:bg-background file:px-3 file:py-2" onChange={(e) => pick(e.target.files?.[0])} aria-label={t("Backup file")} />
          {bundle && (
            <div className="space-y-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3">
              <p><span className="font-medium">{fileName}</span> · {t("from {host}, exported {when}", { host: String(bundle.hostname ?? "?"), when: String(bundle.exported_at ?? "?").slice(0, 16).replace("T", " ") })}</p>
              <p className="text-xs text-muted-foreground">{counts.join(" · ")}</p>
              <label className="grid gap-1.5"><span>{t("Type RESTORE to confirm")}</span><Input className="text-base sm:text-sm" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" /></label>
              <Button variant="destructive" onClick={restore} disabled={busy || confirm.trim().toUpperCase() !== t("RESTORE").toUpperCase()}><Upload className="mr-2 h-4 w-4" />{t("Restore configuration")}</Button>
            </div>
          )}
        </CardContent></Card>
      </div>
      {result?.check && (
        <Card><CardHeader className="pb-2"><CardTitle className="text-base">{t("What came back")}</CardTitle></CardHeader><CardContent>
          <table className="w-full text-sm">
            <thead><tr className="border-b text-left text-muted-foreground"><th className="py-2 pr-4 font-medium">{t("Section")}</th><th className="py-2 pr-4 font-medium">{t("Restored")}</th><th className="py-2 font-medium">{t("Attention")}</th></tr></thead>
            <tbody>{result.check.map((r) => (
              <tr key={r.section} className="border-b align-top last:border-0">
                <td className="py-2 pr-4">{t(LABELS[r.section] ?? r.section)}</td>
                <td className={`whitespace-nowrap py-2 pr-4 tabular-nums ${r.ok === r.total ? "" : "font-medium text-red-600 dark:text-red-400"}`}>{t("{a} of {b}", { a: r.ok, b: r.total })}</td>
                <td className="space-y-0.5 break-words py-2">
                  {r.ok === r.total && !r.extra && <p className="text-muted-foreground">{t("Same as the file")}</p>}
                  {r.missing.length > 0 && <p>{t("Missing: {l}", { l: some(r.missing) })}</p>}
                  {r.different.length > 0 && <p>{r.different[0] ? t("Different from the file: {l}", { l: some(r.different) }) : t("Different from the file")}</p>}
                  {r.extra > 0 && <p className="text-muted-foreground">{t("Already here and not in the file: {n}", { n: r.extra })}</p>}
                </td>
              </tr>))}</tbody>
          </table>
        </CardContent></Card>
      )}
    </div>
  );
}
