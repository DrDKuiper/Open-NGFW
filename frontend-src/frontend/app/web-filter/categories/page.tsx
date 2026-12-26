"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader } from "@/components/crud";
import { WfCategory, WfSettings, errText, wfCategories, wfGet, wfSave } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

// Categorias da lista UT1 instalada no gateway: marcar bloqueia todos os domínios da categoria via DNS.
export default function WfCategoriesPage() {
  const { t, locale } = useI18n();
  const [cur, setCur] = useState<WfSettings | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [cats, setCats] = useState<WfCategory[]>([]);
  const [listsOk, setListsOk] = useState(true);
  const [q, setQ] = useState("");
  const [onlySel, setOnlySel] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const [g, c] = await Promise.all([wfGet(), wfCategories()]);
      setCur(g.settings); setSel(g.settings.blocked_categories); setListsOk(g.lists_dir_present); setCats(c); setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const size = useMemo(() => new Map(cats.map((c) => [c.name, c.domains])), [cats]);
  const total = sel.reduce((n, c) => n + (size.get(c) ?? 0), 0);
  const shown = cats.filter((c) => (!onlySel || sel.includes(c.name)) && c.name.toLowerCase().includes(q.trim().toLowerCase()));
  const changed = cur ? JSON.stringify([...sel].sort()) !== JSON.stringify([...cur.blocked_categories].sort()) : false;

  const save = async () => {
    setSaving(true); setError(""); setNotice("");
    try { const s = await wfSave({ blocked_categories: sel }); setCur(s); setSel(s.blocked_categories); setNotice(t("Settings saved. Generate the files and apply them on the gateway.")); }
    catch (e) { setError(errText(e)); } finally { setSaving(false); }
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("Categories")} subtitle={t("Block whole site categories by DNS, using the UT1 list installed on the gateway.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />
      {!listsOk && <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">{t("The category list is not installed on this server, so no category can be selected.")}</div>}
      {cur && !cur.enabled && <div role="note" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">{t("The web filter is disabled: selected categories are saved but block nothing until it is enabled on the Web Filter page.")}</div>}

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 pb-2">
          <div>
            <CardTitle className="text-base">{t("{n} of {m} categories blocked", { n: sel.length, m: cats.length })}</CardTitle>
            <p className="mt-1 text-xs text-muted-foreground">{t("about {d} domains", { d: total.toLocaleString(locale) })}</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" className="h-4 w-4" checked={onlySel} onChange={(e) => setOnlySel(e.target.checked)} />{t("Only blocked")}</label>
            <div className="relative w-56"><Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input id="wfc-q" className="pl-9" placeholder={t("Search categories")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Search categories")} /></div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-3">
            {shown.map((c) => (
              <label key={c.name} className="flex min-h-[32px] items-center justify-between gap-3 text-sm">
                <span className="flex items-center gap-2"><input type="checkbox" className="h-4 w-4" disabled={!listsOk} checked={sel.includes(c.name)} onChange={() => setSel((s) => (s.includes(c.name) ? s.filter((x) => x !== c.name) : [...s, c.name]))} />{c.name}</span>
                <span className="text-xs tabular-nums text-muted-foreground">{c.domains.toLocaleString(locale)}</span>
              </label>
            ))}
          </div>
          {shown.length === 0 && <p className="text-sm text-muted-foreground">{t("No categories found.")}</p>}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
            <p className="text-xs text-muted-foreground">{t("Large categories (adult, for example) use more memory in Unbound.")}</p>
            <Button onClick={save} disabled={!changed || saving}>{saving ? t("Saving…") : t("Save")}</Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
