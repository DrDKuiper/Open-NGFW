"use client";

import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alerts, PageHeader, SwitchButton } from "@/components/crud";
import { AvStatus, avSave, avStatus, errText } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

// Configuração da verificação (o backend tem um único perfil: ligado/desligado e tamanho máximo do arquivo).
export default function AvProfilePage() {
  const { t } = useI18n();
  const [st, setSt] = useState<AvStatus | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [maxMb, setMaxMb] = useState("25");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const limit = st ? Math.floor(st.max_scan_bytes / 1048576) : 25;

  const load = useCallback(async () => {
    try { const s = await avStatus(); setSt(s); setEnabled(s.settings.enabled); setMaxMb(String(s.settings.max_file_mb)); setError(""); }
    catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const n = Number(maxMb);
  const valid = Number.isInteger(n) && n >= 1 && n <= limit;
  const changed = st ? enabled !== st.settings.enabled || n !== st.settings.max_file_mb : false;
  const save = async () => {
    setSaving(true); setError(""); setNotice("");
    try { await avSave({ enabled, max_file_mb: n }); setNotice(t("Settings saved")); await load(); }
    catch (e) { setError(errText(e)); } finally { setSaving(false); }
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("Scan settings")} subtitle={t("How ClamAV scans the files sent to the panel.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />
      <Card className="max-w-2xl">
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Scan profile")}</CardTitle></CardHeader>
        <CardContent className="space-y-6">
          <div className="flex items-start justify-between gap-4">
            <div><p className="font-medium">{t("Antivirus enabled")}</p><p className="text-sm text-muted-foreground">{t("When off, the panel refuses new scans.")}</p></div>
            <SwitchButton on={enabled} label={t("Antivirus enabled")} onClick={() => setEnabled(!enabled)} />
          </div>
          <div className="grid max-w-xs gap-1.5">
            <Label htmlFor="av-max">{t("Maximum file size (MB)")}</Label>
            <Input id="av-max" inputMode="numeric" value={maxMb} onChange={(e) => setMaxMb(e.target.value)} aria-invalid={!valid} />
            <p className={`text-xs ${valid ? "text-muted-foreground" : "text-rose-600 dark:text-rose-400"}`}>{t("Between 1 and {m} MB (limit of the ClamAV stream on this gateway).", { m: limit })}</p>
          </div>
          <div className="flex justify-end border-t border-border pt-4"><Button onClick={save} disabled={!changed || !valid || saving}>{saving ? t("Saving…") : t("Save")}</Button></div>
        </CardContent>
      </Card>
    </div>
  );
}
