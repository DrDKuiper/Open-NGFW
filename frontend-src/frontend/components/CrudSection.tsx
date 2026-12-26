"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Plus, RefreshCw } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DeleteButton, fieldClass } from "@/components/crud";
import { http } from "@/lib/http";
import { useZones, zoneLabel } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

// Tabela de cadastro genérica (lista + novo + excluir) sobre uma rota REST do backend: GET/POST em `endpoint` e
// DELETE em `endpoint/:id`. As telas de rede usam isto para não repetir o mesmo formulário sete vezes.

export type Field = {
  key: string; label: string; placeholder?: string; help?: string; required?: boolean; half?: boolean;
  type?: "text" | "number" | "bool" | "list" | "select" | "iface";  // iface: placas do gateway; anyLabel acrescenta "qualquer"
  anyLabel?: string; options?: { value: string; label: string }[]; initial?: string | boolean;
};
export type Column<T> = { label: string; render: (r: T) => React.ReactNode; className?: string };

type Row = { id: number | null } & Record<string, unknown>;

export default function CrudSection<T extends Row>({
  title, subtitle, endpoint, columns, fields, createLabel, emptyText, note, rowActions, onChange, deletable = true,
}: {
  title: string; subtitle?: string; endpoint: string; columns: Column<T>[]; fields: Field[]; createLabel: string; emptyText: string;
  note?: React.ReactNode; rowActions?: (r: T, reload: () => Promise<void>) => React.ReactNode; onChange?: (rows: T[]) => void; deletable?: boolean;
}) {
  const { t } = useI18n();
  const { zones } = useZones(fields.some((f) => f.type === "iface"));
  // sem "qualquer", começa pela placa de dentro da rede (a que não sai para a internet)
  const firstIface = (zones?.find((z) => !z.uplink && !z.soft) ?? zones?.[0])?.iface ?? "";
  const blank = () => Object.fromEntries(fields.map((f) => [f.key, f.initial ?? (f.type === "bool" ? false : f.type === "iface" ? (f.anyLabel ? "any" : firstIface) : "")])) as Record<string, string | boolean>;
  const [rows, setRows] = useState<T[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState<Record<string, string | boolean>>(blank);
  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState<number | null>(null);

  // formulário aberto antes de a lista de placas chegar
  useEffect(() => { if (firstIface) setForm((o) => { const miss = fields.filter((f) => f.type === "iface" && !o[f.key]); return miss.length ? { ...o, ...Object.fromEntries(miss.map((f) => [f.key, firstIface])) } : o; }); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [firstIface]);

  const changeRef = useRef(onChange);
  changeRef.current = onChange;
  const load = useCallback(async () => {
    try { const r = await http<T[]>(endpoint); setRows(r); changeRef.current?.(r); setError(""); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setLoading(false); }
  }, [endpoint]);
  useEffect(() => { load(); }, [load]);
  const say = (m: string) => { setNotice(m); setTimeout(() => setNotice(""), 4000); };

  const body = () => {
    const out: Record<string, unknown> = {};
    for (const f of fields) {
      const v = form[f.key];
      if (f.type === "bool") out[f.key] = !!v;
      else if (f.type === "number") out[f.key] = String(v).trim() === "" ? null : Number(v);
      else if (f.type === "list") out[f.key] = String(v).split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
      else out[f.key] = String(v).trim() === "" ? null : String(v).trim();
    }
    return out;
  };
  const create = async () => {
    setFormError("");
    const miss = fields.find((f) => f.required && (f.type === "list" ? !String(form[f.key]).trim() : String(form[f.key] ?? "").trim() === ""));
    if (miss) return setFormError(t("Fill in: {f}", { f: t(miss.label) }));
    const badNum = fields.find((f) => f.type === "number" && String(form[f.key]).trim() !== "" && !/^-?\d+$/.test(String(form[f.key]).trim()));
    if (badNum) return setFormError(t("{f} must be a whole number", { f: t(badNum.label) }));
    setSaving(true);
    try { await http(endpoint, { method: "POST", body: JSON.stringify(body()) }); setOpen(false); say(t("Saved")); await load(); }
    catch (e) { setFormError(e instanceof Error ? e.message : String(e)); } finally { setSaving(false); }
  };
  const remove = async (id: number) => {
    setBusy(id);
    try { await http(`${endpoint}/${id}`, { method: "DELETE" }); say(t("Deleted")); await load(); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3 pb-3">
        <div className="min-w-0">
          <CardTitle className="text-base">{t(title)} <span className="font-normal text-muted-foreground">· {rows.length}</span></CardTitle>
          {subtitle && <p className="mt-1 text-sm text-muted-foreground">{t(subtitle)}</p>}
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={load} aria-label={t("Refresh")}><RefreshCw className="h-3.5 w-3.5" /></Button>
          <Button size="sm" onClick={() => { setForm(blank()); setFormError(""); setOpen(true); }}><Plus className="mr-2 h-3.5 w-3.5" />{t(createLabel)}</Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-3 p-0">
        {note && <p className="mx-6 text-[13px] text-muted-foreground">{note}</p>}
        {error && <p role="alert" className="mx-6 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">{error}</p>}
        {notice && <p role="status" className="mx-6 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-700 dark:text-emerald-300">{notice}</p>}
        <div className="relative overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-muted/25"><tr className="border-y border-border text-left text-xs text-muted-foreground">
              {columns.map((c) => <th key={c.label} className="px-4 py-2.5 font-medium">{t(c.label)}</th>)}
              {(deletable || rowActions) && <th className="px-4 py-2.5 text-right font-medium"><span className="sr-only">{t("Actions")}</span></th>}
            </tr></thead>
            <tbody className="divide-y divide-border/80">
              {loading && rows.length === 0 && [0, 1, 2].map((sk) => (
                <tr key={`sk-${sk}`} aria-hidden="true">
                  {columns.map((c) => (
                    <td key={c.label} className="px-4 py-3"><div className="gk-shimmer h-4 w-24 max-w-full rounded" /></td>
                  ))}
                  {(deletable || rowActions) && <td className="px-4 py-3"><div className="gk-shimmer ml-auto h-4 w-16 rounded" /></td>}
                </tr>
              ))}
              {rows.map((r, i) => (
                <tr key={r.id ?? `k${i}`} className="transition-colors duration-150 hover:bg-muted/40">
                  {columns.map((c) => <td key={c.label} className={`px-4 py-3 ${c.className ?? ""}`}>{c.render(r)}</td>)}
                  {(deletable || rowActions) && (
                    <td className="px-4 py-3 text-right"><div className="flex items-center justify-end gap-2">
                      {rowActions?.(r, load)}
                      {deletable && r.id != null && <DeleteButton label={String(r.name ?? r.hostname ?? r.id)} busy={busy === r.id} onConfirm={() => remove(r.id as number)} />}
                    </div></td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{loading ? t("Loading…") : t(emptyText)}</p>}
        </div>
      </CardContent>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[92vh] max-w-2xl overflow-y-auto">
          <DialogHeader><DialogTitle>{t(createLabel)}</DialogTitle></DialogHeader>
          <div className="grid grid-cols-2 gap-3 py-2">
            {fields.map((f) => {
              const id = `f-${endpoint.replace(/\W/g, "")}-${f.key}`;
              const span = f.half ? "" : "col-span-2";
              if (f.type === "bool") return (
                <label key={f.key} className={`${span} flex min-h-[44px] items-center gap-2 text-sm`}><input id={id} type="checkbox" className="h-4 w-4" checked={!!form[f.key]} onChange={(e) => setForm({ ...form, [f.key]: e.target.checked })} />{t(f.label)}</label>
              );
              return (
                <div key={f.key} className={`${span} grid content-start gap-1.5`}>
                  <Label htmlFor={id}>{t(f.label)}{f.required ? " *" : ""}</Label>
                  {f.type === "iface" ? (
                    <select id={id} className={`${fieldClass} h-10`} value={String(form[f.key] ?? "")} onChange={(e) => setForm({ ...form, [f.key]: e.target.value })}>
                      {f.anyLabel ? <option value="any">{t(f.anyLabel)}</option> : !form[f.key] && <option value="">{zones?.length === 0 ? t("No interface found") : t("Loading…")}</option>}
                      {zones?.filter((z) => f.anyLabel || !z.soft).map((z) => <option key={z.iface} value={z.iface}>{zoneLabel(z)}</option>)}
                    </select>
                  ) : f.type === "select" ? (
                    <select id={id} className={`${fieldClass} h-10`} value={String(form[f.key])} onChange={(e) => setForm({ ...form, [f.key]: e.target.value })}>
                      {f.options?.map((o) => <option key={o.value} value={o.value}>{t(o.label)}</option>)}
                    </select>
                  ) : (
                    <Input id={id} className="text-base sm:text-sm" placeholder={f.placeholder} inputMode={f.type === "number" ? "numeric" : undefined} value={String(form[f.key] ?? "")} onChange={(e) => setForm({ ...form, [f.key]: e.target.value })} />
                  )}
                  {f.help && <p className="text-xs text-muted-foreground">{t(f.help)}</p>}
                </div>
              );
            })}
            {formError && <p role="alert" className="col-span-2 text-sm text-rose-600 dark:text-rose-400">{formError}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>{t("Cancel")}</Button>
            <Button onClick={create} disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
