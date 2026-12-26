"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { AlertOctagon, AlertTriangle, CheckCircle2, ChevronRight, Info, RefreshCw } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/crud";
import { Item, Level, loadAttention } from "@/lib/attention";
import { fmtTime } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

// Central de alertas: junta o que pede atenção agora, vindo de fontes reais (IPS, antivírus, saúde do gateway,
// links, recursos e bases de assinaturas). Cada item leva à tela onde se resolve.
export default function AlertsPage() {
  const { t, locale } = useI18n();
  const [items, setItems] = useState<Item[] | null>(null);
  const [at, setAt] = useState<Date | null>(null);

  const load = useCallback(async () => {
    setItems(await loadAttention(t, locale)); setAt(new Date());
  }, [t, locale]);
  useEffect(() => { load(); const i = setInterval(load, 60_000); return () => clearInterval(i); }, [load]);

  const icon = (l: Level) => (l === "critical" ? <AlertOctagon className="h-5 w-5 text-rose-600 dark:text-rose-400" /> : l === "warning" ? <AlertTriangle className="h-5 w-5 text-amber-600 dark:text-amber-400" /> : <Info className="h-5 w-5 text-sky-600 dark:text-sky-400" />);
  const count = (l: Level) => items?.filter((i) => i.level === l).length ?? 0;

  return (
    <div className="space-y-6">
      <PageHeader title={t("Alerts")} subtitle={t("What needs attention now, from the IPS, antivirus, gateway health, links and resources.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <div className="grid gap-4 sm:grid-cols-3">
        {(["critical", "warning", "info"] as Level[]).map((l) => (
          <Card key={l}><CardContent className="flex items-center gap-3 p-5">{icon(l)}<div><p className="text-2xl font-semibold tabular-nums">{items ? count(l) : "—"}</p><p className="text-sm text-muted-foreground">{t(l === "critical" ? "critical" : l === "warning" ? "attention" : "information")}</p></div></CardContent></Card>
        ))}
      </div>
      <Card><CardContent className="divide-y divide-border p-0">
        {items === null && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{t("Loading…")}</p>}
        {items?.length === 0 && <p className="flex items-center justify-center gap-2 px-6 py-12 text-sm text-emerald-700 dark:text-emerald-400"><CheckCircle2 className="h-5 w-5" />{t("Nothing needs attention right now.")}</p>}
        {items?.map((i, n) => (
          <Link key={n} href={i.href} className="flex items-start gap-3 px-6 py-4 hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none">
            <span className="mt-0.5 flex-none">{icon(i.level)}</span>
            <span className="min-w-0 flex-1"><span className="block font-medium">{i.title}</span><span className="block truncate text-sm text-muted-foreground">{i.detail}</span></span>
            {i.at && <span className="flex-none text-xs tabular-nums text-muted-foreground">{fmtTime(i.at, locale)}</span>}
            <ChevronRight className="mt-0.5 h-4 w-4 flex-none text-muted-foreground" />
          </Link>
        ))}
      </CardContent></Card>
      {at && <p className="text-xs text-muted-foreground">{t("Checked at {when}. Updates every minute.", { when: at.toLocaleTimeString(locale) })}</p>}
    </div>
  );
}
