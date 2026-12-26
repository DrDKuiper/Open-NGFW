"use client";

import { useCallback, useEffect, useState } from "react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alerts, PageHeader } from "@/components/crud";
import { useApply } from "@/components/ApplyNote";
import { useStats } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

type Data = { engine: string | null; bases: { name: string; version: number; signatures: number; built: string; checked: string }[] };
const ABOUT: Record<string, string> = { main: "Main database, rarely changes", daily: "Daily database, with new threats", bytecode: "Special detection programs" };

export default function AvSignaturesPage() {
  const { t, locale } = useI18n();
  const [d, setD] = useState<Data | null>(null);
  const [error, setError] = useState("");
  const { stats } = useStats(15_000);
  const { busy, note, apply } = useApply("av-update");
  const load = useCallback(async () => { try { const r = await fetch("/intel/clamav", { cache: "no-store" }); if (!r.ok) throw new Error(`HTTP ${r.status}`); setD(await r.json()); setError(""); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } }, []);
  useEffect(() => { load(); }, [load]);
  const daily = d?.bases.find((b) => b.name === "daily"); const total = d?.bases.reduce((a, b) => a + b.signatures, 0) ?? 0;
  const age = daily ? Math.floor((Date.now() - new Date(daily.built).getTime()) / 86400_000) : null;
  const box = (l: string, v: string, s?: string) => <Card className="p-4"><p className="text-[13px] text-muted-foreground">{l}</p><p className="mt-1 text-xl font-semibold">{v}</p>{s && <p className="text-xs text-muted-foreground">{s}</p>}</Card>;
  const when = (x: string) => new Date(x).toLocaleString(locale);
  return (
    <div className="space-y-5">
      <PageHeader title={t("Signatures")} subtitle={t("Virus definitions used by ClamAV. They update by themselves several times a day.")}><Button size="sm" disabled={busy} onClick={async () => { await apply(); await load(); }}>{t("Update now")}</Button></PageHeader>
      <Alerts error={error} />{note}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {box(t("Known threats"), d ? total.toLocaleString(locale) : "—")}{box(t("Daily database"), daily ? String(daily.version) : "—", age === null ? undefined : age <= 0 ? t("published today") : t("published {n} day(s) ago", { n: age }))}
        {box(t("Engine"), d?.engine ? `ClamAV ${d.engine}` : "—", stats ? (stats.units["clamav-daemon"] === "active" ? t("running") : t("stopped")) : undefined)}{box(t("Automatic update"), stats ? (stats.units["clamav-freshclam"] === "active" ? t("On") : t("Off")) : "—", daily ? t("last change {when}", { when: when(daily.checked) }) : undefined)}
      </div>
      <Card className="relative overflow-x-auto"><table className="w-full min-w-[620px] text-sm"><thead><tr className="border-b border-border bg-muted/50 text-left text-xs text-muted-foreground">{["Database", "Version", "Signatures", "Published", "Received"].map((h) => <th key={h} className="px-4 py-2 font-medium">{t(h)}</th>)}</tr></thead><tbody className="divide-y divide-border">{d?.bases.map((b) => <tr key={b.name}><td className="px-4 py-2.5 font-medium">{b.name}<span className="block text-xs font-normal text-muted-foreground">{t(ABOUT[b.name] ?? "")}</span></td><td className="px-4 py-2.5 tabular-nums">{b.version}</td><td className="px-4 py-2.5 tabular-nums">{b.signatures.toLocaleString(locale)}</td><td className="px-4 py-2.5 tabular-nums">{when(b.built)}</td><td className="px-4 py-2.5 tabular-nums">{when(b.checked)}</td></tr>)}</tbody></table></Card>
    </div>
  );
}
