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
import { SERVICES } from "@/lib/services";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

type Svc = { id: number; name: string; protocol: string; src_port: string | null; dst_port: string | null; comment: string | null };
const EMPTY = { name: "", protocol: "tcp", dst_port: "", comment: "" };
const BUILTIN = ["HTTP", "HTTPS", "SSH", "DNS", "PING"];

export default function ServiceObjectsPage() {
  const { t } = useI18n();
  const [rows, setRows] = useState<Svc[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [group, setGroup] = useState("");
  const [notice, setNotice] = useState("");
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState<number | null>(null);

  const load = useCallback(async () => {
    try { setRows(await http<Svc[]>("/firewall/service-objects")); setError(""); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const say = (m: string) => { setNotice(m); setTimeout(() => setNotice(""), 4000); };

  const create = async () => {
    setFormError("");
    if (!form.name.trim()) return setFormError(t("Name is required"));
    setSaving(true);
    try {
      await http("/firewall/service-objects", { method: "POST", body: JSON.stringify({ name: form.name.trim(), protocol: form.protocol, dst_port: form.dst_port.trim() || null, comment: form.comment.trim() || null }) });
      setOpen(false); setForm(EMPTY); say(t("Object created")); await load();
    } catch (e) { setFormError(e instanceof Error ? e.message : String(e)); } finally { setSaving(false); }
  };
  const remove = async (id: number) => {
    setBusy(id);
    try { await http(`/firewall/service-objects/${id}`, { method: "DELETE" }); say(t("Object deleted")); await load(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };

  const fold = (x: string) => x.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
  const has = (port: string) => { const n = Number(q.trim()); return /^\d+$/.test(q.trim()) && port.split(",").some((p) => { const [a, b = a] = p.split("-").map(Number); return n >= a && n <= b; }); };
  const list = SERVICES.filter((x) => (!group || x.group === group) && (!q.trim() || has(x.ports) || fold(`${x.name} ${x.about} ${x.group}`).includes(fold(q.trim()))));
  const groups = Array.from(new Set(SERVICES.map((x) => x.group)));

  return (
    <div className="space-y-6">
      <PageHeader title={t("Service Objects")} subtitle={t("Named protocol and port combinations that rules can reference.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
        <Button size="sm" onClick={() => { setForm(EMPTY); setFormError(""); setOpen(true); }}><Plus className="mr-2 h-3.5 w-3.5" />{t("New object")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />
      <Card><CardContent className="p-0">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] text-sm">
            <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
              <th className="px-4 py-2.5 font-medium">{t("Name")}</th><th className="px-3 py-2.5 font-medium">{t("Protocol")}</th>
              <th className="px-3 py-2.5 font-medium">{t("Destination port")}</th><th className="px-3 py-2.5 font-medium">{t("Comment")}</th>
              <th className="px-4 py-2.5 text-right font-medium">{t("Delete")}</th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {rows.map((o) => (
                <tr key={o.id}>
                  <td className="px-4 py-2.5 font-medium">{o.name}{BUILTIN.includes(o.name) && <Badge variant="outline" className="ml-2">{t("Built-in")}</Badge>}</td>
                  <td className="px-3 py-2.5 uppercase">{o.protocol}</td>
                  <td className="px-3 py-2.5 tabular-nums">{o.dst_port || "—"}</td>
                  <td className="max-w-[240px] truncate px-3 py-2.5 text-muted-foreground">{o.comment || "—"}</td>
                  <td className="px-4 py-2.5 text-right">{BUILTIN.includes(o.name) ? <span className="text-xs text-muted-foreground">—</span> : <DeleteButton label={o.name} busy={busy === o.id} onConfirm={() => remove(o.id)} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <p className="px-6 py-12 text-center text-sm text-muted-foreground">{loading ? t("Loading…") : t("No objects yet.")}</p>}
        </div>
      </CardContent></Card>
      <Card>
        <div className="flex flex-wrap items-end justify-between gap-3 p-4"><div><h2 className="text-base font-semibold">{t("Common services")} <span className="font-normal text-muted-foreground">· {list.length}</span></h2><p className="mt-0.5 text-[13px] text-muted-foreground">{t("Ready to use: type the name in the service field of a rule.")}</p></div>
          <div className="flex flex-wrap gap-2"><select className={`${fieldClass} !w-auto`} aria-label={t("Group")} value={group} onChange={(e) => setGroup(e.target.value)}><option value="">{t("All groups")}</option>{groups.map((g) => <option key={g}>{g}</option>)}</select><Input className="h-9 w-56 text-base sm:text-sm" placeholder={t("Name or port, e.g. 3389")} aria-label={t("Search services")} value={q} onChange={(e) => setQ(e.target.value)} /></div></div>
        <div className="relative max-h-[560px] overflow-auto border-t border-border"><table className="w-full min-w-[640px] text-sm"><thead className="sticky top-0 bg-card shadow-[0_1px_0_hsl(var(--border))]"><tr className="text-left text-xs text-muted-foreground"><th className="px-4 py-2 font-medium">{t("Name")}</th><th className="px-3 py-2 font-medium">{t("Protocol")}</th><th className="px-3 py-2 font-medium">{t("Port")}</th><th className="px-3 py-2 font-medium">{t("Group")}</th><th className="px-3 py-2 font-medium">{t("Description")}</th></tr></thead>
          <tbody className="divide-y divide-border">{list.map((x) => <tr key={x.name}><td className="px-4 py-2 font-medium">{x.name}</td><td className="px-3 py-2">{x.proto}</td><td className="px-3 py-2 tabular-nums">{x.ports.replace(/,/g, ", ")}</td><td className="px-3 py-2 text-muted-foreground">{x.group}</td><td className="px-3 py-2 text-muted-foreground">{x.about}</td></tr>)}</tbody></table>{list.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{t("Nothing found.")}</p>}</div>
      </Card>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader><DialogTitle>{t("New object")}</DialogTitle></DialogHeader>
          <div className="grid gap-4 py-2">
            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-1.5"><Label htmlFor="v-name">{t("Name")}</Label><Input id="v-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              <div className="grid gap-1.5"><Label htmlFor="v-proto">{t("Protocol")}</Label>
                <select id="v-proto" className={fieldClass} value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value })}>
                  <option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="any">{t("Any")}</option></select></div>
            </div>
            <div className="grid gap-1.5"><Label htmlFor="v-port">{t("Destination port")}</Label><Input id="v-port" placeholder="8080 · 8000-8100" value={form.dst_port} onChange={(e) => setForm({ ...form, dst_port: e.target.value })} /></div>
            <div className="grid gap-1.5"><Label htmlFor="v-c">{t("Comment")}</Label><Input id="v-c" value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} /></div>
            {formError && <p role="alert" className="text-sm text-rose-600 dark:text-rose-400">{formError}</p>}
          </div>
          <DialogFooter><Button variant="outline" onClick={() => setOpen(false)}>{t("Cancel")}</Button><Button onClick={create} disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
