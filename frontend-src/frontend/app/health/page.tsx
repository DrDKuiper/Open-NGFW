"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, ChevronRight, HelpCircle, RefreshCw, XCircle } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/crud";
import { Check, Severity, loadPosture } from "@/lib/posture";
import { useI18n } from "@/lib/i18n";

const SEV: Severity[] = ["high", "medium", "low"];
const LABEL: Record<Severity, string> = { high: "High severity", medium: "Medium severity", low: "Low severity" };

export default function HealthPage() {
  const { t } = useI18n();
  const [checks, setChecks] = useState<Check[] | null>(null);
  const [failedOnly, setFailedOnly] = useState(false);
  const load = useCallback(() => { loadPosture().then(setChecks); }, []);
  useEffect(() => { load(); const i = setInterval(load, 60_000); return () => clearInterval(i); }, [load]);

  return (
    <div className="space-y-5">
      <PageHeader title={t("Configuration health")} subtitle={t("Compares the current state of the gateway with what is recommended.")}>
        <Button variant={failedOnly ? "default" : "outline"} size="sm" aria-pressed={failedOnly} onClick={() => setFailedOnly(!failedOnly)}>{t("Non-compliant only")}</Button>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      {!checks && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
      {checks && SEV.map((s) => {
        const all = checks.filter((c) => c.severity === s);
        const rows = failedOnly ? all.filter((c) => c.ok === false) : [...all].sort((a, b) => Number(a.ok ?? 1) - Number(b.ok ?? 1));
        return (
          <section key={s} aria-label={t(LABEL[s])}>
            <h2 className="mb-2 text-sm font-semibold">{t(LABEL[s])} <span className="font-normal text-muted-foreground">{t("{a} of {b} compliant", { a: all.filter((c) => c.ok).length, b: all.length })}</span></h2>
            <Card><ul className="divide-y divide-border">
              {rows.length === 0 && <li className="px-4 py-3 text-sm text-muted-foreground">{t("Nothing pending here.")}</li>}
              {rows.map((c) => (
                <li key={c.id}>
                  <Link href={c.href} className="flex items-center gap-3 px-4 py-3 hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none">
                    {c.ok === null ? <HelpCircle className="h-5 w-5 flex-none text-muted-foreground" aria-hidden="true" /> : c.ok ? <CheckCircle2 className="h-5 w-5 flex-none text-emerald-600 dark:text-emerald-400" aria-hidden="true" /> : <XCircle className="h-5 w-5 flex-none text-rose-600 dark:text-rose-400" aria-hidden="true" />}
                    <span className="min-w-0 flex-1"><span className="block text-sm font-medium">{t(c.title)}</span>{!c.ok && <span className="block text-[13px] text-muted-foreground">{t(c.why)}</span>}</span>
                    <span className="flex-none text-xs text-muted-foreground">{c.ok === null ? t("Not checked") : c.ok ? t("Compliant") : t("Non-compliant")}</span>
                    <ChevronRight className="h-4 w-4 flex-none text-muted-foreground" aria-hidden="true" />
                  </Link>
                </li>
              ))}
            </ul></Card>
          </section>
        );
      })}
    </div>
  );
}
