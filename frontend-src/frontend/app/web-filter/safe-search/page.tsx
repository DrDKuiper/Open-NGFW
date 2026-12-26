"use client";

import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import DnsReach from "@/components/DnsReach";
import { Alerts, PageHeader, SwitchButton } from "@/components/crud";
import { WfSettings, errText, wfGet, wfSave } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

// Busca segura forçada por DNS: o Unbound do gateway responde os domínios de busca com os endereços "seguros" de cada serviço.
const ITEMS: { key: "safe_search" | "youtube_restrict"; title: string; how: string }[] = [
  { key: "safe_search", title: "Force safe search", how: "Google, Bing and DuckDuckGo answer through their safe-search addresses (forcesafesearch.google.com, strict.bing.com, safe.duckduckgo.com). Explicit results are hidden and users cannot turn it off." },
  { key: "youtube_restrict", title: "Restricted mode on YouTube", how: "YouTube answers through restrictmoderate.youtube.com (moderate restricted mode), which hides videos marked as mature content." },
];

export default function SafeSearchPage() {
  const { t } = useI18n();
  const [cur, setCur] = useState<WfSettings | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    try { setCur((await wfGet()).settings); setError(""); } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const flip = async (key: "safe_search" | "youtube_restrict") => {
    if (!cur) return;
    setBusy(key); setError(""); setNotice("");
    try { setCur(await wfSave({ [key]: !cur[key] })); setNotice(t("Settings saved. Generate the files and apply them on the gateway.")); }
    catch (e) { setError(errText(e)); } finally { setBusy(null); }
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("Safe Search")} subtitle={t("Enforced by the gateway's DNS for every client that uses it.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />
      <DnsReach />
      {cur && !cur.enabled && <div role="note" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">{t("The web filter is disabled: these options are saved but take effect only when it is enabled on the Web Filter page.")}</div>}

      <div className="grid gap-4 md:grid-cols-2">
        {ITEMS.map((it) => (
          <Card key={it.key}><CardContent className="flex gap-4 p-5">
            <div className="min-w-0 flex-1">
              <p className="font-medium">{t(it.title)}</p>
              <p className="mt-1 text-sm text-muted-foreground">{t(it.how)}</p>
              <p className={`mt-3 text-sm font-medium ${cur?.[it.key] ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground"}`}>{cur ? (cur[it.key] ? t("On") : t("Off")) : "…"}</p>
            </div>
            <SwitchButton on={!!cur?.[it.key]} label={t(it.title)} disabled={!cur || busy !== null} onClick={() => flip(it.key)} />
          </CardContent></Card>
        ))}
      </div>
    </div>
  );
}
