"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Pencil, Plus } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Alerts, DeleteButton, PageHeader, fieldClass } from "@/components/crud";
import { FirewallNote } from "@/components/PolicyBar";
import { putJson } from "@/components/ApplyNote";
import { errText } from "@/lib/engines";
import { KINDS, Kind, LIST_NAME, List, MAX_ITEMS, itemsText, loadLists, parseItems, usesList } from "@/lib/lists";
import { Nat, Rule, loadRules } from "@/lib/policy";
import { http } from "@/lib/http";
import { readExtra } from "@/lib/rule-extra";
import { useI18n } from "@/lib/i18n";

type Form = { old: string | null; name: string; kind: Kind; about: string; text: string };
const SAMPLE: Record<Kind, string> = { ip: "10.0.3.45 # servidor de hora\n10.0.6.0/24\n10.0.10.5-10.0.10.20", port: "80\n443\n8000-8100 # câmeras", mac: "00:1a:2b:3c:4d:5e # recepção" };

export default function ListsPage() {
  const { t } = useI18n();
  const [lists, setLists] = useState<List[] | null>(null);
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [nats, setNats] = useState<Nat[]>([]);
  const [form, setForm] = useState<Form | null>(null);
  const [error, setError] = useState("");
  const [formError, setFormError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => { try { const [l, r, n] = await Promise.all([loadLists(), loadRules(), http<Nat[]>("/nat")]); setLists(l); setRules(r); setNats(n); setError(""); } catch (e) { setError(errText(e)); } }, []);
  useEffect(() => { load(); const k = new URLSearchParams(window.location.search).get("new"); if (k && k in KINDS) setForm({ old: null, name: "", kind: k as Kind, about: "", text: "" }); }, [load]);
  const uses = (name: string) => [
    ...(rules ?? []).filter((r) => usesList(readExtra(r), name)).map((r) => ({ key: r.id, href: `/firewall/rules/${r.id}`, label: `#${r.id} ${r.name}`, enabled: r.enabled })),
    ...nats.filter((n) => usesList(readExtra({ schedule: n.category as string | null }), name)).map((n) => ({ key: n.id, href: `/firewall/nat/${encodeURIComponent(n.id)}`, label: `NAT ${n.protocol}: ${n.comment || n.translated_ip}`, enabled: n.enabled })),
  ];
  const say = (m: string) => { setNotice(m); setTimeout(() => setNotice(""), 5000); };
  // relê antes de gravar, para não desfazer o que outra aba acabou de salvar
  const store = async (change: (l: List[]) => List[]) => { await putJson("/intel/settings/lists", { lists: change(await loadLists()) }); await load(); };
  const parsed = form ? parseItems(form.kind, form.text) : null;

  const save = async () => {
    if (!form || !parsed) return;
    const name = form.name.trim().replace(/\s+/g, " "); setFormError("");
    if (!LIST_NAME.test(name)) return setFormError(t("Name: up to 40 letters, numbers, spaces, dots or hyphens, starting with a letter or number."));
    if (!form.old && lists?.some((l) => l.name === name)) return setFormError(t("There is already a list with this name."));
    if (parsed.bad.length) return setFormError(t("Not valid for this type: {x}", { x: parsed.bad.slice(0, 5).join(", ") }));
    if (!parsed.items.length && (!form.old || uses(form.old).length)) return setFormError(t("Add at least one item."));
    if (parsed.items.length > MAX_ITEMS) return setFormError(t("A list holds up to {n} items.", { n: MAX_ITEMS }));
    setBusy(true);
    const next: List = { name, kind: form.kind, about: form.about.trim(), items: parsed.items };
    try { await store((l) => (form.old ? l.map((x) => (x.name === form.old ? next : x)) : [...l, next])); say(uses(name).some((r) => r.enabled) ? t("Saved. The rules that use it change when you apply them to the gateway.") : t("Saved")); setForm(null); }
    catch (e) { setFormError(errText(e)); } finally { setBusy(false); }
  };
  const remove = async (name: string) => { setBusy(true); try { await store((l) => l.filter((x) => x.name !== name)); say(t("Deleted")); } catch (e) { setError(errText(e)); } finally { setBusy(false); } };

  return (
    <div className="space-y-5">
      <PageHeader title={t("Lists")} subtitle={t("Groups of addresses, ports or MACs. Change the list once and every rule that uses it follows.")}><Button size="sm" onClick={() => { setFormError(""); setForm({ old: null, name: "", kind: "ip", about: "", text: "" }); }}><Plus className="mr-2 h-3.5 w-3.5" />{t("New list")}</Button></PageHeader>
      <FirewallNote />
      <Alerts error={error} notice={notice} />
      <Card><div className="overflow-x-auto"><table className="w-full min-w-[720px] text-sm">
        <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">{["Name", "Type", "Items", "Used in"].map((h) => <th key={h} className="px-4 py-2.5 font-medium">{t(h)}</th>)}<th className="px-4 py-2.5"><span className="sr-only">{t("Actions")}</span></th></tr></thead>
        <tbody className="divide-y divide-border">{(lists ?? []).map((l) => { const u = uses(l.name); return (
          <tr key={l.name} className="align-top"><td className="px-4 py-3"><span className="font-medium">{l.name}</span>{l.about && <span className="block text-xs text-muted-foreground">{l.about}</span>}</td><td className="px-4 py-3">{t(KINDS[l.kind])}</td>
            <td className="px-4 py-3"><span className="tabular-nums">{l.items.length}</span><span className="block text-xs text-muted-foreground">{l.items.slice(0, 4).map((i) => i.v).join(", ")}{l.items.length > 4 && ` ${t("and {n} more", { n: l.items.length - 4 })}`}</span></td>
            <td className="px-4 py-3">{u.length ? u.map((r) => <Link key={r.key} href={r.href} className="block underline-offset-2 hover:underline">{r.label}</Link>) : <span className="text-muted-foreground">{t("No rule")}</span>}</td>
            <td className="whitespace-nowrap px-4 py-3 text-right"><button className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground" aria-label={`${t("Edit")}: ${l.name}`} title={t("Edit")} onClick={() => { setFormError(""); setForm({ old: l.name, name: l.name, kind: l.kind, about: l.about, text: itemsText(l) }); }}><Pencil className="h-4 w-4" /></button>{rules && !u.length && <DeleteButton label={l.name} busy={busy} onConfirm={() => remove(l.name)} />}</td></tr>); })}</tbody>
      </table>{!lists?.length && <p className="px-6 py-12 text-center text-sm text-muted-foreground">{lists ? t("No lists yet. Example: a list with the IPs of the cameras, used in several rules.") : t("Loading…")}</p>}</div></Card>
      <Dialog open={!!form} onOpenChange={(o) => !o && setForm(null)}><DialogContent aria-describedby={undefined} className="max-h-[92vh] overflow-y-auto">{form && parsed && <>
        <DialogHeader><DialogTitle>{form.old ? form.old : t("New list")}</DialogTitle></DialogHeader>
        <div className="grid gap-4 py-2">
          {!form.old && <div className="grid gap-3 sm:grid-cols-2"><div className="grid gap-1.5"><Label htmlFor="l-name">{t("Name")}</Label><Input id="l-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="grid gap-1.5"><Label htmlFor="l-kind">{t("Type")}</Label><select id="l-kind" className={`${fieldClass} !h-10`} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as Kind })}>{Object.entries(KINDS).map(([k, l]) => <option key={k} value={k}>{t(l)}</option>)}</select></div></div>}
          <div className="grid gap-1.5"><Label htmlFor="l-about">{t("Description")}</Label><Input id="l-about" value={form.about} onChange={(e) => setForm({ ...form, about: e.target.value })} /></div>
          <div className="grid gap-1.5"><Label htmlFor="l-items">{t("Items")}</Label><textarea id="l-items" rows={10} spellCheck={false} placeholder={SAMPLE[form.kind]} className="w-full rounded-md border border-input bg-background px-3 py-2 text-base focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary sm:text-sm" value={form.text} onChange={(e) => setForm({ ...form, text: e.target.value })} />
            <p className="text-[13px] text-muted-foreground">{t("One per line, or pasted with commas. After # goes a comment.")} {t("{n} items", { n: parsed.items.length })}{parsed.bad.length > 0 && <span className="text-rose-600 dark:text-rose-400"> · {t("Not valid for this type: {x}", { x: parsed.bad.slice(0, 5).join(", ") })}</span>}</p></div>
          {formError && <p role="alert" className="text-sm text-rose-600 dark:text-rose-400">{formError}</p>}
        </div>
        <DialogFooter><Button variant="outline" onClick={() => setForm(null)}>{t("Cancel")}</Button><Button onClick={save} disabled={busy}>{busy ? t("Saving…") : t("Save")}</Button></DialogFooter></>}</DialogContent></Dialog>
    </div>
  );
}
