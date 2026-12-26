"use client";

import { useCallback, useEffect, useState } from "react";

export type FwState = { applied: boolean; routing: boolean; at: string | null; pending: { deadline: number } | null; changed: boolean };
export async function loadFirewall(): Promise<FwState> {
  const r = await fetch("/intel/firewall", { cache: "no-store" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}
export function useFirewall(every = 10_000) {
  const [fw, setFw] = useState<FwState | null>(null);
  const reload = useCallback(() => loadFirewall().then(setFw).catch(() => {}), []);
  useEffect(() => { reload(); const i = setInterval(reload, every); return () => clearInterval(i); }, [reload, every]);
  return { fw, reload };
}

type Last = { at: string; ok: boolean; summary: string } | null;
// Pede uma ação ao gk-ngfw-fix e espera o resultado. null = não respondeu a tempo.
export async function runAction(id: string): Promise<{ ok: boolean; summary: string } | null> {
  const last = async (): Promise<Last> => {
    const r = await fetch("/fix/status", { cache: "no-store" }).catch(() => null);
    if (!r?.ok) return null;
    return ((await r.json()) as { actions?: { id: string; last: Last }[] }).actions?.find((a) => a.id === id)?.last ?? null;
  };
  const before = (await last())?.at;
  const r = await fetch("/fix/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) });
  if (!r.ok) return null;
  for (let i = 0; i < 40; i++) {
    await new Promise((ok) => setTimeout(ok, 1500));
    const l = await last();
    if (l && l.at !== before) return l;
  }
  return null;
}
