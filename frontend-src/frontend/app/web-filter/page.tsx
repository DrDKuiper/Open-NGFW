"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import DnsReach from "@/components/DnsReach";
import { Alerts, PageHeader } from "@/components/crud";
import EngineFiles from "@/components/EngineFiles";
import EngineControl from "@/components/EngineControl";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

type Settings = { enabled: boolean; blocked_categories: string[]; blocked_domains: string[]; allowed_domains: string[]; safe_search: boolean; youtube_restrict: boolean };
type Cat = { name: string; domains: number };
type Check = { domain: string; blocked: boolean; enabled: boolean; allowed_by: string | null; manual_rule: string | null; category: string | null };
const lines = (v: string) => v.split(/[\n,;]+/).map((x) => x.trim()).filter(Boolean);

export default function WebFilterPage() {
  const { t, locale } = useI18n();
  const [form, setForm] = useState<Settings | null>(null);
  const [blocked, setBlocked] = useState("");
  const [allowed, setAllowed] = useState("");
  const [listsOk, setListsOk] = useState(true);
  const [cats, setCats] = useState<Cat[]>([]);
  const [filter, setFilter] = useState("");
  const [domain, setDomain] = useState("");
  const [check, setCheck] = useState<Check | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await http<{ settings: Settings; lists_dir_present: boolean }>("/webfilter/settings");
      setForm(r.settings); setBlocked(r.settings.blocked_domains.join("\n")); setAllowed(r.settings.allowed_domains.join("\n")); setListsOk(r.lists_dir_present);
      setCats(await http<Cat[]>("/webfilter/categories")); setError("");
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const save = async () => {
    if (!form) return;
    setSaving(true); setError(""); setNotice("");
    try {
      const r = await http<Settings>("/webfilter/settings", { method: "POST", body: JSON.stringify({ ...form, blocked_domains: lines(blocked), allowed_domains: lines(allowed) }) });
      setForm(r); setBlocked(r.blocked_domains.join("\n")); setAllowed(r.allowed_domains.join("\n")); setNotice(t("Settings saved. Generate the files and apply them on the gateway."));
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setSaving(false); }
  };
  const runCheck = async () => {
    setCheck(null); setError("");
    try { setCheck(await http<Check>(`/webfilter/check?domain=${encodeURIComponent(domain.trim())}`)); } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  const toggle = (c: string) => form && setForm({ ...form, blocked_categories: form.blocked_categories.includes(c) ? form.blocked_categories.filter((x) => x !== c) : [...form.blocked_categories, c] });
  const shown = useMemo(() => cats.filter((c) => c.name.toLowerCase().includes(filter.trim().toLowerCase())), [cats, filter]);
  const total = useMemo(() => cats.filter((c) => form?.blocked_categories.includes(c.name)).reduce((a, c) => a + c.domains, 0), [cats, form]);

  return (
    <div className="space-y-6">
      <PageHeader title={t("Web Filter")} subtitle={t("DNS-based filtering: blocked domains stop resolving. It works for HTTPS without decrypting traffic.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />
      <DnsReach />
      <EngineControl />
      {!listsOk && <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">{t("The category list is not installed on this server, so no category can be selected.")}</div>}

      {form && (
        <>
          <Card>
            <CardHeader className="pb-2"><CardTitle className="text-base">{t("Policy")}</CardTitle></CardHeader>
            <CardContent className="flex flex-wrap gap-x-8 gap-y-3">
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />{t("Web filter enabled")}</label>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.safe_search} onChange={(e) => setForm({ ...form, safe_search: e.target.checked })} />{t("Force safe search (Google, Bing, DuckDuckGo)")}</label>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.youtube_restrict} onChange={(e) => setForm({ ...form, youtube_restrict: e.target.checked })} />{t("Restricted mode on YouTube")}</label>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-base">{t("Blocked categories")}</CardTitle>
              <p className="text-xs text-muted-foreground">{t("{n} categories selected · about {d} domains", { n: form.blocked_categories.length, d: total.toLocaleString(locale) })}. {t("Large categories (adult, for example) use more memory in Unbound.")}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="relative max-w-sm"><Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input className="pl-9" placeholder={t("Search categories")} value={filter} onChange={(e) => setFilter(e.target.value)} aria-label={t("Search categories")} /></div>
              <div className="grid gap-x-4 gap-y-1.5 sm:grid-cols-2 lg:grid-cols-3">
                {shown.map((c) => (
                  <label key={c.name} className="flex items-center justify-between gap-2 text-sm"><span className="flex items-center gap-2"><input type="checkbox" checked={form.blocked_categories.includes(c.name)} onChange={() => toggle(c.name)} />{c.name}</span><span className="text-xs tabular-nums text-muted-foreground">{c.domains.toLocaleString(locale)}</span></label>
                ))}
              </div>
              {cats.length === 0 && <p className="text-sm text-muted-foreground">{t("No categories found.")}</p>}
            </CardContent>
          </Card>

          <div className="grid gap-4 md:grid-cols-2">
            <Card><CardHeader className="pb-2"><CardTitle className="text-base">{t("Always block")}</CardTitle></CardHeader><CardContent className="grid gap-1.5"><Label htmlFor="wf-b">{t("Domains, one per line (subdomains included)")}</Label><textarea id="wf-b" rows={6} className="rounded-md border border-input bg-background p-2 text-sm" value={blocked} onChange={(e) => setBlocked(e.target.value)} /></CardContent></Card>
            <Card><CardHeader className="pb-2"><CardTitle className="text-base">{t("Always allow")}</CardTitle></CardHeader><CardContent className="grid gap-1.5"><Label htmlFor="wf-a">{t("Domains, one per line. They override categories.")}</Label><textarea id="wf-a" rows={6} className="rounded-md border border-input bg-background p-2 text-sm" value={allowed} onChange={(e) => setAllowed(e.target.value)} /></CardContent></Card>
          </div>
          <div className="flex justify-end"><Button onClick={save} disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button></div>

          <Card>
            <CardHeader className="pb-2"><CardTitle className="text-base">{t("Test a domain")}</CardTitle><p className="text-xs text-muted-foreground">{t("Uses the saved settings.")}</p></CardHeader>
            <CardContent className="space-y-3">
              <div className="flex max-w-xl gap-2"><Input placeholder="exemplo.com.br" value={domain} onChange={(e) => setDomain(e.target.value)} onKeyDown={(e) => e.key === "Enter" && runCheck()} aria-label={t("Domain")} /><Button variant="outline" onClick={runCheck} disabled={!domain.trim()}>{t("Check")}</Button></div>
              {check && (
                <p role="status" className={`text-sm ${check.blocked ? "text-rose-600 dark:text-rose-400" : "text-emerald-700 dark:text-emerald-400"}`}>
                  {check.blocked ? t("Blocked") : t("Not blocked")}: {check.domain}
                  {check.category ? ` · ${t("category")} ${check.category}` : ""}{check.manual_rule ? ` · ${t("manual rule")} ${check.manual_rule}` : ""}{check.allowed_by ? ` · ${t("allowed by")} ${check.allowed_by}` : ""}{!check.enabled ? ` · ${t("filter is disabled")}` : ""}
                </p>
              )}
            </CardContent>
          </Card>
        </>
      )}
      <EngineFiles files={[{ name: "unbound/open-ngfw-webfilter.conf", label: "open-ngfw-webfilter.conf" }]} />
    </div>
  );
}
