"use client";

import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alerts, PageHeader } from "@/components/crud";
import { WfCheck, WfSettings, errText, lines, wfCheck, wfGet, wfSave } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

// Listas manuais do filtro web (bloquear sempre / liberar sempre) e teste de um domínio contra a política salva.
export default function WfListsPage() {
  const { t } = useI18n();
  const [cur, setCur] = useState<WfSettings | null>(null);
  const [blocked, setBlocked] = useState("");
  const [allowed, setAllowed] = useState("");
  const [domain, setDomain] = useState("");
  const [check, setCheck] = useState<WfCheck | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const g = await wfGet();
      setCur(g.settings); setBlocked(g.settings.blocked_domains.join("\n")); setAllowed(g.settings.allowed_domains.join("\n")); setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const changed = cur ? blocked.trim() !== cur.blocked_domains.join("\n") || allowed.trim() !== cur.allowed_domains.join("\n") : false;
  const save = async () => {
    setSaving(true); setError(""); setNotice("");
    try {
      const s = await wfSave({ blocked_domains: lines(blocked), allowed_domains: lines(allowed) });
      setCur(s); setBlocked(s.blocked_domains.join("\n")); setAllowed(s.allowed_domains.join("\n"));
      setNotice(t("Settings saved. Generate the files and apply them on the gateway."));
    } catch (e) { setError(errText(e)); } finally { setSaving(false); }
  };
  const runCheck = async () => {
    setError(""); setCheck(null);
    try { setCheck(await wfCheck(domain.trim())); } catch (e) { setError(errText(e)); }
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("Domain lists")} subtitle={t("Domains that are always blocked or always allowed, regardless of categories.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Always block")} <span className="font-normal text-muted-foreground">· {lines(blocked).length}</span></CardTitle></CardHeader>
          <CardContent className="grid gap-1.5"><Label htmlFor="wfl-b">{t("Domains, one per line (subdomains included)")}</Label><textarea id="wfl-b" rows={10} spellCheck={false} className="rounded-md border border-input bg-background p-2 font-mono text-sm" value={blocked} onChange={(e) => setBlocked(e.target.value)} /></CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("Always allow")} <span className="font-normal text-muted-foreground">· {lines(allowed).length}</span></CardTitle></CardHeader>
          <CardContent className="grid gap-1.5"><Label htmlFor="wfl-a">{t("Domains, one per line. They override categories.")}</Label><textarea id="wfl-a" rows={10} spellCheck={false} className="rounded-md border border-input bg-background p-2 font-mono text-sm" value={allowed} onChange={(e) => setAllowed(e.target.value)} /></CardContent>
        </Card>
      </div>
      <div className="flex justify-end"><Button onClick={save} disabled={!changed || saving}>{saving ? t("Saving…") : t("Save")}</Button></div>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Test a domain")}</CardTitle><p className="text-xs text-muted-foreground">{t("Uses the saved settings.")}</p></CardHeader>
        <CardContent className="space-y-3">
          <div className="flex max-w-xl gap-2"><Input id="wfl-test" placeholder="exemplo.com.br" value={domain} onChange={(e) => setDomain(e.target.value)} onKeyDown={(e) => e.key === "Enter" && domain.trim() && runCheck()} aria-label={t("Domain")} /><Button variant="outline" onClick={runCheck} disabled={!domain.trim()}>{t("Check")}</Button></div>
          {check && (
            <p role="status" className={`text-sm ${check.blocked ? "text-rose-600 dark:text-rose-400" : "text-emerald-700 dark:text-emerald-400"}`}>
              {check.blocked ? t("Blocked") : t("Not blocked")}: {check.domain}
              {check.category ? ` · ${t("category")} ${check.category}` : ""}{check.manual_rule ? ` · ${t("manual rule")} ${check.manual_rule}` : ""}{check.allowed_by ? ` · ${t("allowed by")} ${check.allowed_by}` : ""}{!check.enabled ? ` · ${t("filter is disabled")}` : ""}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
