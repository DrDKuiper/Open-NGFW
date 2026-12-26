"use client";

import { useEffect, useState } from "react";
import { fieldClass } from "@/components/crud";
import { ZoneDef, loadZoneDefs } from "@/lib/zones";
import type { Zone } from "@/lib/policy";
import { useI18n } from "@/lib/i18n";

// Origem ou destino de uma regra: qualquer, uma zona inteira ou uma só interface.
export default function ZoneSelect({ id, value, anyLabel, zones, onChange, className = "", label }: { id?: string; value: string; anyLabel: string; zones: Zone[]; onChange: (v: string) => void; className?: string; label?: string }) {
  const { t } = useI18n();
  const [defs, setDefs] = useState<ZoneDef[]>([]);
  useEffect(() => { loadZoneDefs().then(setDefs).catch(() => {}); }, []);
  const known = defs.some((d) => d.name === value) || zones.some((z) => z.iface === value);
  return (
    <select id={id} aria-label={label} className={`${fieldClass} ${className}`} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">{anyLabel}</option>
      <optgroup label={t("Whole zone")}>{defs.map((d) => { const m = zones.filter((z) => z.zone === d.name).map((z) => z.alias); return <option key={d.name} value={d.name}>{d.name} ({m.length ? m.join(", ") : t("no interface")})</option>; })}</optgroup>
      <optgroup label={t("Only one interface")}>{zones.map((z) => <option key={z.iface} value={z.iface}>{z.zone} · {z.alias} ({z.iface})</option>)}</optgroup>
      {value && !known && <option value={value}>{value}</option>}
    </select>
  );
}
