"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alerts } from "@/components/crud";
import { applyEngines, errText, ipsSave } from "@/lib/engines";
import { ZoneDef, loadZoneDefs, useZones } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

type Applied = { mode: "ids" | "ips"; ifaces: string[]; at: string } | null;
const same = (a: string[], b: string[]) => a.length === b.length && [...a].sort().join() === [...b].sort().join();

// Onde o Suricata inspeciona: zonas inteiras (acompanham as placas da zona) e/ou interfaces avulsas.
// Guarda os nomes em monitored_interfaces; quem troca zona por placa é o ids.py, na hora de aplicar.
export default function IdsScope({ saved, mode, onChanged }: { saved: string[]; mode: "ids" | "ips"; onChanged: () => void }) {
  const { t } = useI18n();
  const { zones } = useZones();
  const [defs, setDefs] = useState<ZoneDef[]>([]);
  const [sel, setSel] = useState<string[]>(saved);
  const [applied, setApplied] = useState<Applied>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const key = saved.join();
  useEffect(() => { setSel(key ? key.split(",") : []); }, [key]);
  useEffect(() => { loadZoneDefs().then(setDefs).catch((e) => setError(errText(e))); }, []);
  const loadApplied = useCallback(() => fetch("/intel/ids", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then((r) => setApplied(r?.applied ?? null)).catch(() => {}), []);
  useEffect(() => { loadApplied(); }, [loadApplied]);

  const members = (z: string) => (zones ?? []).filter((x) => x.zone === z);
  const resolve = (s: string[]) => (zones ?? []).filter((z) => s.includes(z.iface) || s.includes(z.zone)).map((z) => z.iface);
  const label = (i: string) => { const z = zones?.find((x) => x.iface === i); return z ? z.alias : i; };
  const toggle = (n: string) => setSel((s) => (s.includes(n) ? s.filter((x) => x !== n) : [...s, n]));
  const chosen = resolve(sel);
  const both = chosen.length > 1 && (zones ?? []).some((z) => chosen.includes(z.iface) && z.uplink) && (zones ?? []).some((z) => chosen.includes(z.iface) && !z.uplink);
  // também pega a placa que mudou de zona depois da última aplicação
  const pending = !!zones && !!applied && (!same(chosen, applied.ifaces) || applied.mode !== mode);

  const run = async () => {
    setError(""); setNotice(""); setBusy(t("Saving…"));
    try {
      await ipsSave({ monitored_interfaces: sel });
      const r = await applyEngines((s) => setBusy(s === "generate" ? t("Generating the configuration files…") : t("Installing and starting the engine on the gateway (may take a minute)…")));
      if (r.ok) setNotice(r.summary); else setError(r.summary || t("It failed. Details are in /var/lib/gk-ngfw-fix/log on the gateway."));
      await loadApplied(); onChanged();
    } catch (e) { setError(errText(e) === "gk-ngfw-fix" ? t("Could not send the request. Check that gk-ngfw-fix is installed on the gateway.") : errText(e)); }
    finally { setBusy(""); }
  };

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{t("Where to inspect")}</CardTitle>
        <p className="text-sm text-muted-foreground">{t("Choose whole zones or single interfaces. A zone follows the interfaces that belong to it.")}</p>
      </CardHeader>
      <CardContent className="space-y-4">
        <Alerts error={error} notice={notice} />
        {!zones ? <p className="text-sm text-muted-foreground">{t("Loading…")}</p> : (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {[...defs, ...(zones.some((z) => !defs.some((d) => d.name === z.zone)) ? [{ name: "", about: "" }] : [])].map((d) => {
              const m = d.name ? members(d.name) : zones.filter((z) => !defs.some((x) => x.name === z.zone));
              const whole = !!d.name && sel.includes(d.name);
              return (
                <fieldset key={d.name || "-"} className={`rounded-lg border p-3 ${whole ? "border-primary bg-primary/5" : "border-border"}`}>
                  <legend className="sr-only">{d.name || t("No zone")}</legend>
                  {d.name
                    ? <label className="flex min-h-9 items-center gap-2 text-sm font-semibold"><input type="checkbox" checked={whole} disabled={!!busy || (!m.length && !whole)} onChange={() => toggle(d.name)} /><span className="min-w-0 truncate" title={d.name}>{d.name}</span><span className="ml-auto whitespace-nowrap text-xs font-normal text-muted-foreground">{t("Whole zone")}</span></label>
                    : <p className="flex min-h-9 items-center text-sm font-semibold">{t("No zone")}</p>}
                  <div className="mt-1 border-t border-border pt-1">
                    {m.map((z) => (
                      <label key={z.iface} className="flex min-h-9 items-center gap-2 text-sm">
                        <input type="checkbox" checked={whole || sel.includes(z.iface)} disabled={!!busy || whole} onChange={() => toggle(z.iface)} />
                        <span className="min-w-0 truncate">{z.alias}</span><span className="ml-auto font-mono text-xs text-muted-foreground">{z.iface}</span>
                      </label>
                    ))}
                    {!m.length && <p className="flex min-h-9 items-center text-xs text-muted-foreground">{t("no interface")}</p>}
                  </div>
                </fieldset>
              );
            })}
          </div>
        )}
        <div className="space-y-1 text-sm">
          <p>{applied ? t("Inspecting now: {x}", { x: applied.ifaces.map(label).join(", ") || "—" }) : t("Not applied from this screen yet.")}</p>
          {pending && <p role="note" className="text-amber-700 dark:text-amber-300">{t("The selection differs from what is running. Apply to make it take effect.")}</p>}
          {zones && !chosen.length && <p role="note" className="text-amber-700 dark:text-amber-300">{t("Choose at least one zone or interface.")}</p>}
          {both && mode === "ids" && <p className="text-muted-foreground">{t("Watching LAN and WAN together shows the same connection twice: with the internal address and with the address after NAT.")}</p>}
          {mode === "ips" && <p className="text-muted-foreground">{t("In prevention mode, traffic that enters or leaves these interfaces goes through Suricata. After applying here, also apply the rules in Firewall.")}</p>}
        </div>
        <div className="flex flex-wrap items-center justify-end gap-3">
          {busy && <p role="status" className="flex items-center gap-2 text-sm"><Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />{busy}</p>}
          <Button className="h-11" onClick={run} disabled={!!busy || !zones || !chosen.length}>{t("Save and apply")}</Button>
        </div>
      </CardContent>
    </Card>
  );
}
