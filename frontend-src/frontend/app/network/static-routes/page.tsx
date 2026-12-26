"use client";

import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, DeleteButton, PageHeader } from "@/components/crud";
import { useApply } from "@/components/ApplyNote";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { Zone, loadZones } from "@/lib/policy";
import { useI18n } from "@/lib/i18n";

type Saved = { id: number; destination: string; gateway: string; metric: number; source: string; comment: string | null };
type Kernel = { dst: string; via: string | null; dev: string; metric: number; origin: "gatekeeper" | "connected" | "interface" };
const ORIGIN = { gatekeeper: "Static route", connected: "Directly connected", interface: "Interface settings" };
const EMPTY = { destination: "", gateway: "", metric: "100", comment: "" };

export default function StaticRoutesPage() {
  const { t } = useI18n();
  const [rows, setRows] = useState<Saved[] | null>(null);
  const [kernel, setKernel] = useState<Kernel[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(false);
  const [f, setF] = useState(EMPTY);
  const [to, setTo] = useState("");
  const [path, setPath] = useState<{ found: boolean; gateway: string | null; dev: string | null; source: string | null } | null>(null);
  const { busy, note, apply } = useApply("route-apply");
  const load = useCallback(async () => {
    try {
      setRows((await http<Saved[]>("/network/routes")).filter((r) => r.source === "configured"));
      const k = await fetch("/intel/route", { cache: "no-store" }); if (k.ok) setKernel(await k.json()); setError("");
    } catch (e) { setError(errText(e)); setRows((r) => r ?? []); }
  }, []);
  useEffect(() => { load(); loadZones().then(setZones).catch(() => {}); const i = setInterval(load, 10_000); return () => clearInterval(i); }, [load]);
  const name = (d: string | null) => { const z = zones.find((x) => x.iface === d); return z ? `${z.zone} · ${z.alias}` : d ?? "—"; };
  const add = async () => {
    let made: number | null = null;
    const ok = await apply(async () => { made = (await http<{ id: number }>("/network/static-routes", { method: "POST", body: JSON.stringify({ destination: f.destination.trim(), gateway: f.gateway.trim(), metric: Number(f.metric) || 100, interface_name: null, comment: f.comment.trim() || null }) })).id; });
    // recusada pelo gateway: não fica cadastrada
    if (ok) { setOpen(false); setF(EMPTY); } else if (made !== null) await http(`/network/static-routes/${made}`, { method: "DELETE" }).catch(() => {});
    await load();
  };
  const remove = async (id: number) => { await apply(() => http(`/network/static-routes/${id}`, { method: "DELETE" })); await load(); };
  const live = (r: Saved) => kernel.some((k) => k.origin === "gatekeeper" && k.dst.replace(/\/32$/, "") === r.destination.replace(/\/32$/, "") && k.via === r.gateway);
  const th = "px-3 py-2 font-medium first:pl-4", td = "px-3 py-2.5 first:pl-4";
  const inp = (k: keyof typeof EMPTY, label: string, ph: string, help?: string) => <label className="grid content-start gap-1 text-[13px]">{t(label)}<Input className="text-base sm:text-sm" placeholder={ph} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />{help && <span className="text-xs text-muted-foreground">{t(help)}</span>}</label>;

  return (
    <div className="space-y-5">
      <PageHeader title={t("Static Routes")} subtitle={t("Paths to networks that are behind another router. They take effect when saved and come back after a restart.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
        <Button size="sm" aria-expanded={open} onClick={() => setOpen(!open)}><Plus className="mr-2 h-3.5 w-3.5" />{t("New route")}</Button>
      </PageHeader>
      <Alerts error={error} />
      {open && <Card className="p-4"><form className="space-y-3" onSubmit={(e) => { e.preventDefault(); add(); }}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{inp("destination", "Destination network", "192.168.50.0/24")}{inp("gateway", "Next hop", "10.0.0.254", "Router that knows the way; it must be on a network connected to this gateway.")}{inp("metric", "Metric", "100", "The lowest wins.")}{inp("comment", "Description", "")}</div>
        <div className="flex gap-2"><Button type="submit" disabled={busy || !f.destination.trim() || !f.gateway.trim()}>{t("Save and apply")}</Button><Button type="button" variant="ghost" onClick={() => setOpen(false)}>{t("Cancel")}</Button></div>
      </form></Card>}
      {note}
      <Card className="relative overflow-x-auto"><table className="w-full min-w-[640px] text-sm">
        <thead><tr className="border-b border-border bg-muted/50 text-left text-xs text-muted-foreground"><th className={th}>{t("Destination")}</th><th className={th}>{t("Next hop")}</th><th className={th}>{t("Metric")}</th><th className={th}>{t("Description")}</th><th className={th}>{t("Status")}</th><th className={th}><span className="sr-only">{t("Actions")}</span></th></tr></thead>
        <tbody className="divide-y divide-border">{rows?.map((r) => <tr key={r.id}><td className={`${td} font-medium tabular-nums`}>{r.destination}</td><td className={`${td} tabular-nums`}>{r.gateway}</td><td className={`${td} tabular-nums`}>{r.metric}</td><td className={`${td} text-muted-foreground`}>{r.comment || "—"}</td><td className={td}>{live(r) ? <span className="text-emerald-700 dark:text-emerald-400">{t("In effect")}</span> : <span className="text-rose-600 dark:text-rose-400">{t("Not in effect")}</span>}</td><td className={`${td} text-right`}><DeleteButton label={r.destination} busy={busy} onConfirm={() => remove(r.id)} /></td></tr>)}</tbody>
      </table>{rows?.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{t("No static route. Networks connected to the gateway and the internet do not need one.")}</p>}</Card>

      <div className="grid items-start gap-5 lg:grid-cols-2">
        <Card className="p-4"><h2 className="text-sm font-semibold">{t("Test a destination")}</h2><p className="mb-3 mt-0.5 text-[13px] text-muted-foreground">{t("Shows which way the gateway would send a packet.")}</p>
          <form className="flex gap-2" onSubmit={async (e) => { e.preventDefault(); const r = await fetch(`/intel/route?to=${encodeURIComponent(to.trim())}`, { cache: "no-store" }); setPath(r.ok ? await r.json() : { found: false, gateway: null, dev: null, source: null }); }}><Input className="text-base sm:text-sm" placeholder="1.1.1.1" aria-label={t("IP address")} value={to} onChange={(e) => setTo(e.target.value)} /><Button type="submit" variant="outline" disabled={!to.trim()}>{t("Test")}</Button></form>
          {path && <p role="status" className="mt-3 text-sm">{path.found ? <>{t("Leaves through")} <strong>{name(path.dev)}</strong>{path.gateway ? <> {t("via")} <span className="tabular-nums">{path.gateway}</span></> : ` (${t("same network")})`}, {t("with source")} <span className="tabular-nums">{path.source}</span></> : t("No route, or invalid address.")}</p>}
        </Card>
        <Card className="relative overflow-x-auto"><h2 className="px-4 pb-2 pt-4 text-sm font-semibold">{t("Routing table in use")}</h2><table className="w-full text-[13px]"><thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className={th}>{t("Destination")}</th><th className={th}>{t("Next hop")}</th><th className={th}>{t("Interface")}</th><th className={th}>{t("Metric")}</th><th className={th}>{t("Origin")}</th></tr></thead>
          <tbody className="divide-y divide-border">{kernel.map((k, i) => <tr key={i}><td className={`${td} tabular-nums`}>{k.dst === "default" ? t("Internet (default)") : k.dst}</td><td className={`${td} tabular-nums`}>{k.via ?? "—"}</td><td className={td}>{name(k.dev)}</td><td className={`${td} tabular-nums`}>{k.metric}</td><td className={`${td} text-muted-foreground`}>{t(ORIGIN[k.origin])}</td></tr>)}</tbody></table></Card>
      </div>
    </div>
  );
}
