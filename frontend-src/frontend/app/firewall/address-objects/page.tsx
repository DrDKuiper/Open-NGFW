"use client";

import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Alerts, DeleteButton, PageHeader, fieldClass } from "@/components/crud";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

type Obj = { id: number; name: string; address_type: string; value: string; comment: string | null };
const EMPTY = { name: "", address_type: "host", value: "", comment: "" };
const TYPES: [string, string][] = [["host", "Host"], ["network", "Network (CIDR)"], ["range", "IP range"]];
const BUILTIN = ["any", "all", "localhost", "dns_servers"];

export default function AddressObjectsPage() {
  const { t } = useI18n();
  const [rows, setRows] = useState<Obj[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState<number | null>(null);

  const load = useCallback(async () => {
    try { setRows(await http<Obj[]>("/firewall/address-objects")); setError(""); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const say = (m: string) => { setNotice(m); setTimeout(() => setNotice(""), 4000); };

  const create = async () => {
    setFormError("");
    if (!form.name.trim() || !form.value.trim()) return setFormError(t("Name and value are required"));
    setSaving(true);
    try {
      await http("/firewall/address-objects", { method: "POST", body: JSON.stringify({ name: form.name.trim(), address_type: form.address_type, value: form.value.trim(), comment: form.comment.trim() || null }) });
      setOpen(false); setForm(EMPTY); say(t("Object created")); await load();
    } catch (e) { setFormError(e instanceof Error ? e.message : String(e)); } finally { setSaving(false); }
  };
  const remove = async (id: number) => {
    setBusy(id);
    try { await http(`/firewall/address-objects/${id}`, { method: "DELETE" }); say(t("Object deleted")); await load(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };

  return (
    <div className="space-y-6">
      <PageHeader title={t("Address Objects")} subtitle={t("Named addresses that rules can reference.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
        <Button size="sm" onClick={() => { setForm(EMPTY); setFormError(""); setOpen(true); }}><Plus className="mr-2 h-3.5 w-3.5" />{t("New object")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />
      <Card><CardContent className="p-0">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[620px] text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="px-4 py-2.5 font-medium">{t("Name")}</th><th className="px-3 py-2.5 font-medium">{t("Type")}</th>
              <th className="px-3 py-2.5 font-medium">{t("Value")}</th><th className="px-3 py-2.5 font-medium">{t("Comment")}</th>
              <th className="px-4 py-2.5 text-right font-medium">{t("Delete")}</th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {rows.map((o) => (
                <tr key={o.id}>
                  <td className="px-4 py-2.5 font-medium">{o.name}{BUILTIN.includes(o.name) && <Badge variant="outline" className="ml-2">{t("Built-in")}</Badge>}</td>
                  <td className="px-3 py-2.5">{o.address_type}</td>
                  <td className="px-3 py-2.5 tabular-nums">{o.value}</td>
                  <td className="max-w-[240px] truncate px-3 py-2.5 text-muted-foreground">{o.comment || "—"}</td>
                  <td className="px-4 py-2.5 text-right">{BUILTIN.includes(o.name) ? <span className="text-xs text-muted-foreground">—</span> : <DeleteButton label={o.name} busy={busy === o.id} onConfirm={() => remove(o.id)} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <p className="px-6 py-12 text-center text-sm text-muted-foreground">{loading ? t("Loading…") : t("No objects yet.")}</p>}
        </div>
      </CardContent></Card>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader><DialogTitle>{t("New object")}</DialogTitle></DialogHeader>
          <div className="grid gap-4 py-2">
            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-1.5"><Label htmlFor="a-name">{t("Name")}</Label><Input id="a-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              <div className="grid gap-1.5"><Label htmlFor="a-type">{t("Type")}</Label>
                <select id="a-type" className={fieldClass} value={form.address_type} onChange={(e) => setForm({ ...form, address_type: e.target.value })}>
                  {TYPES.map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}</select></div>
            </div>
            <div className="grid gap-1.5"><Label htmlFor="a-val">{t("Value")}</Label><Input id="a-val" placeholder="10.0.0.0/24 · 10.0.0.1-10.0.0.9 · servidor.local" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} /></div>
            <div className="grid gap-1.5"><Label htmlFor="a-c">{t("Comment")}</Label><Input id="a-c" value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} /></div>
            {formError && <p role="alert" className="text-sm text-rose-600 dark:text-rose-400">{formError}</p>}
          </div>
          <DialogFooter><Button variant="outline" onClick={() => setOpen(false)}>{t("Cancel")}</Button><Button onClick={create} disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
