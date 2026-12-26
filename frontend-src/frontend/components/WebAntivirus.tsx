"use client";

import { useCallback, useEffect, useState } from "react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { FormRow } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { useStats } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

/** Antivírus no tráfego do proxy (c-icap + ClamAV). */
export default function WebAntivirus() {
  const { t } = useI18n();
  const [d, setD] = useState<{ web: boolean; max_mb: number } | null>(null);
  const { stats } = useStats(10_000);
  const { busy, note, apply } = useApply("av-apply");
  const load = useCallback(() => fetch("/intel/settings/av", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then(setD).catch(() => {}), []);
  useEffect(() => { load(); }, [load]);
  if (!d) return null;
  const on = stats?.units["c-icap"] === "active" && stats?.units["squid"] === "active";
  return (
    <Card><div className="flex items-center gap-2 px-5 pt-4"><span className={`h-2 w-2 rounded-full ${on ? "bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" /><h2 className="text-sm font-semibold">{t("Real-time protection in the proxy")}: {on ? t("running") : t("off")}</h2></div><div className="py-2">
      <FormRow label={t("Status")} hint={t("Downloads over HTTP that go through the proxy are checked before reaching the machine. Files over HTTPS are encrypted and are not seen by the antivirus.")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={d.web} onChange={(e) => setD({ ...d, web: e.target.checked })} />{t("Check what passes through the proxy")}</label></FormRow>
      <FormRow label={t("Largest file checked (MB)")} htmlFor="av-max"><Input id="av-max" className="max-w-32 text-base sm:text-sm" inputMode="numeric" value={String(d.max_mb)} onChange={(e) => setD({ ...d, max_mb: Number(e.target.value.replace(/\D/g, "")) })} /></FormRow>
    </div><div className="flex flex-wrap items-center gap-3 border-t border-border px-5 py-3"><Button disabled={busy} onClick={async () => { await apply(() => putJson("/intel/settings/av", d)); await load(); }}>{t("Save and apply")}</Button>{note}</div></Card>
  );
}
