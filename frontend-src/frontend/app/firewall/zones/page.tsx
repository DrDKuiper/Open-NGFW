"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Pencil, Plus } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Alerts, DeleteButton, PageHeader } from "@/components/crud";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import PolicyBar from "@/components/PolicyBar";
import { Nat, Rule, Zone, loadRules, loadZones } from "@/lib/policy";
import { ZONE_NAME, ZoneDef, loadZoneDefs, moveIface, saveZoneDefs, toZoneName } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

type Form = { old: ZoneDef | null; name: string; about: string; ifaces: string[] };

// Zona = função da interface no cadastro. As regras podem citar a zona inteira; ao aplicar, o firewall.py troca pelas placas.
export default function ZonesPage() {
  const { t } = useI18n();
  const [ifs, setIfs] = useState<Zone[] | null>(null);
  const [defs, setDefs] = useState<ZoneDef[]>([]);
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [nats, setNats] = useState<Nat[] | null>(null);
  const [form, setForm] = useState<Form | null>(null);
  const [error, setError] = useState("");
  const [formError, setFormError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { const [z, d, r, n] = await Promise.all([loadZones(), loadZoneDefs(), loadRules(), http<Nat[]>("/nat")]); setIfs(z); setDefs(d); setRules(r); setNats(n); setError(""); } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const members = (z: string) => ifs?.filter((i) => i.zone === z) ?? [];
  const direct = (z: string) => (rules ?? []).filter((r) => r.in_interface === z || r.out_interface === z).length + (nats ?? []).filter((n) => n.interface === z).length;
  const viaIface = (z: string) => { const m = members(z).map((i) => i.iface); return (rules ?? []).filter((r) => m.includes(r.in_interface ?? "") || m.includes(r.out_interface ?? "")).length + (nats ?? []).filter((n) => m.includes(n.interface ?? "")).length; };

  const save = async () => {
    if (!form) return;
    const name = form.old?.name ?? toZoneName(form.name); setFormError("");
    if (!ZONE_NAME.test(name)) return setFormError(t("The name needs to start with a letter."));
    if (!form.old && defs.some((d) => d.name === name)) return setFormError(t("There is already a zone with this name."));
    if (!form.old && ifs?.some((i) => i.iface.toUpperCase() === name)) return setFormError(t("This is the name of an interface. Choose another."));
    setBusy(true);
    try {
      if (!form.old) await saveZoneDefs([...defs, { name, about: form.about.trim() }]);
      else if (!form.old.builtin) await saveZoneDefs(defs.map((d) => (d.name === name ? { ...d, about: form.about.trim() } : d)));
      for (const i of form.ifaces) if (ifs?.find((x) => x.iface === i)?.zone !== name) await moveIface(i, name);
      setForm(null); setNotice(t("Saved")); setTimeout(() => setNotice(""), 4000);
    } catch (e) { setFormError(errText(e)); } finally { setBusy(false); await load(); }
  };
  const remove = async (d: ZoneDef) => { setBusy(true); try { await saveZoneDefs(defs.filter((x) => x.name !== d.name)); setNotice(t("Deleted")); setTimeout(() => setNotice(""), 4000); } catch (e) { setError(errText(e)); } finally { setBusy(false); await load(); } };
  const th = "px-3 py-2 font-medium";

  return (
    <div className="space-y-5">
      <PageHeader title={t("Zones")} subtitle={t("Group interfaces with the same level of trust. A rule can use the whole zone, and new interfaces placed in it follow the same rules.")}>
        <Button size="sm" disabled={!ifs} onClick={() => { setFormError(""); setForm({ old: null, name: "", about: "", ifaces: [] }); }}><Plus className="mr-2 h-3.5 w-3.5" />{t("New zone")}</Button>
      </PageHeader>
      <PolicyBar />
      <Alerts error={error} notice={notice} />
      <Card className="relative overflow-x-auto">
        <table className="w-full min-w-[760px] text-sm">
          <thead><tr className="border-b border-border bg-muted/50 text-left text-xs text-muted-foreground"><th className="px-4 py-2 font-medium">{t("Zone")}</th><th className={th}>{t("Interfaces")}</th><th className={th}>{t("Networks")}</th><th className={th}>{t("Description")}</th><th className={`${th} text-right`}>{t("Rules that use it")}</th><th className="px-4 py-2"><span className="sr-only">{t("Actions")}</span></th></tr></thead>
          <tbody className="divide-y divide-border">{defs.map((d) => {
            const m = members(d.name), used = direct(d.name);
            return (
              <tr key={d.name} className="align-top">
                <td className="px-4 py-3 font-semibold">{d.name}</td>
                <td className="px-3 py-3">{m.length ? m.map((i) => <Link key={i.iface} href={`/network/interfaces/${encodeURIComponent(i.iface)}`} className="block underline-offset-2 hover:underline">{i.alias} <span className="text-muted-foreground">({i.iface})</span></Link>) : <span className="text-muted-foreground">{t("none")}</span>}</td>
                <td className="px-3 py-3 tabular-nums">{m.flatMap((i) => i.ipv4).map((a) => <span key={a} className="block">{a}</span>)}</td>
                <td className="px-3 py-3 text-muted-foreground">{d.builtin ? t(d.about) : d.about || "—"}</td>
                <td className="px-3 py-3 text-right tabular-nums">{rules ? used + viaIface(d.name) : "—"}</td>
                <td className="px-4 py-2"><div className="flex items-center justify-end gap-2">
                  <Button size="sm" variant="outline" aria-label={`${t("Edit")} ${d.name}`} title={t("Edit")} onClick={() => { setFormError(""); setForm({ old: d, name: d.name, about: d.about, ifaces: m.map((i) => i.iface) }); }}><Pencil className="h-3.5 w-3.5" /></Button>
                  {!d.builtin && rules && nats && ifs && (m.length || used ? <span className="max-w-40 text-xs text-muted-foreground">{t("In use: to delete, take out the interfaces and rules")}</span> : <DeleteButton label={d.name} busy={busy} onConfirm={() => remove(d)} />)}
                </div></td>
              </tr>);
          })}</tbody>
        </table>
      </Card>
      {ifs?.some((i) => !i.soft && !defs.some((d) => d.name === i.zone)) && <p className="text-sm text-amber-700 dark:text-amber-400">{t("Interfaces without a zone: {n}", { n: ifs.filter((i) => !i.soft && !defs.some((d) => d.name === i.zone)).map((i) => i.alias).join(", ") })}</p>}

      <Dialog open={!!form} onOpenChange={(o) => !o && setForm(null)}>
        <DialogContent aria-describedby={undefined} className="max-h-[92vh] max-w-xl overflow-y-auto">{form && (
          <form className="grid gap-4" onSubmit={(e) => { e.preventDefault(); save(); }}>
            <DialogHeader><DialogTitle>{form.old ? t("Zone {n}", { n: form.old.name }) : t("New zone")}</DialogTitle></DialogHeader>
            {!form.old && <div className="grid gap-1.5"><Label htmlFor="z-name">{t("Name")} *</Label><Input id="z-name" autoFocus className="text-base sm:text-sm" placeholder={t("VISITORS")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /><p className="text-xs text-muted-foreground">{form.name && toZoneName(form.name) !== form.name ? t("Will be saved as {n}", { n: toZoneName(form.name) || "—" }) : t("Up to 15 letters and numbers.")}</p></div>}
            {!form.old?.builtin && <div className="grid gap-1.5"><Label htmlFor="z-about">{t("Description")}</Label><Input id="z-about" className="text-base sm:text-sm" maxLength={200} value={form.about} onChange={(e) => setForm({ ...form, about: e.target.value })} /></div>}
            <fieldset className="grid gap-1"><legend className="mb-1.5 text-sm font-medium">{t("Interfaces")}</legend>
              {ifs?.filter((i) => !i.soft).map((i) => { const here = !!form.old && i.zone === form.old.name; return (
                <label key={i.iface} className="flex min-h-10 items-center gap-3 rounded-md border border-border px-3 py-1.5 text-sm"><input type="checkbox" className="h-4 w-4" checked={form.ifaces.includes(i.iface)} disabled={here} onChange={(e) => setForm({ ...form, ifaces: e.target.checked ? [...form.ifaces, i.iface] : form.ifaces.filter((x) => x !== i.iface) })} /><span className="flex-1">{i.alias} <span className="text-muted-foreground">({i.iface}) {i.ipv4[0]}</span></span><span className="text-xs text-muted-foreground">{here ? t("already here") : t("today in {z}", { z: i.zone })}</span></label>); })}
              <p className="mt-1 text-xs text-muted-foreground">{t("Each interface belongs to one zone. To take one out, place it in another zone.")}</p>
            </fieldset>
            {formError && <p role="alert" className="text-sm text-rose-600 dark:text-rose-400">{formError}</p>}
            <DialogFooter><Button type="button" variant="outline" onClick={() => setForm(null)}>{t("Cancel")}</Button><Button type="submit" disabled={busy || (!form.old && !form.name.trim())}>{busy ? t("Saving…") : t("Save")}</Button></DialogFooter>
          </form>)}
        </DialogContent>
      </Dialog>
    </div>
  );
}
