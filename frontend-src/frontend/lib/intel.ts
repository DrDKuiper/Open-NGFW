"use client";

import { useEffect, useMemo, useState } from "react";

// Enriquecimento de IPs no navegador: pede ao servidor do painel (/intel/enrich), guarda por 10 minutos.
export type LocalHost = { hostname: string | null; vendor: string | null; mac: string | null; vlan: string | null; device_type: string | null; open_ports: number[]; last_seen: string | null };
export type Intel = {
  ip: string; scope: "public" | "private" | "loopback" | "link-local" | "multicast" | "cgnat" | "reserved";
  cc: string | null; country: string | null; continent: string | null; asn: number | null; org: string | null; rdns?: string | null; local?: LocalHost | null;
};

const cache = new Map<string, { v: Intel; at: number }>();
const TTL = 10 * 60_000;
const isIp = (s: string) => /^[0-9a-fA-F:.]{2,45}$/.test(s) && (s.includes(".") || s.includes(":"));

export async function fetchIntel(ips: string[], opts: { rdns?: boolean; locale?: string } = {}): Promise<Record<string, Intel>> {
  const now = Date.now();
  const want = Array.from(new Set(ips.filter(isIp)));
  const missing = want.filter((ip) => { const c = cache.get(ip); return !c || now - c.at > TTL || (opts.rdns && c.v.rdns === undefined); });
  for (let i = 0; i < missing.length; i += 500) {
    const part = missing.slice(i, i + 500);
    const r = await fetch("/intel/enrich", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ips: part, rdns: !!opts.rdns, locale: opts.locale }) });
    if (!r.ok) break;
    const { results } = (await r.json()) as { results: Record<string, Intel> };
    for (const [ip, v] of Object.entries(results)) cache.set(ip, { v, at: Date.now() });
  }
  return Object.fromEntries(want.map((ip) => [ip, cache.get(ip)?.v]).filter(([, v]) => v)) as Record<string, Intel>;
}

export function useIntel(ips: string[], opts: { rdns?: boolean; locale?: string } = {}) {
  const key = useMemo(() => Array.from(new Set(ips)).sort().join(","), [ips]);
  const [data, setData] = useState<Record<string, Intel>>({});
  useEffect(() => {
    let alive = true;
    if (!key) { setData({}); return; }
    fetchIntel(key.split(","), opts).then((d) => alive && setData(d)).catch(() => {});
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, opts.rdns, opts.locale]);
  return data;
}

// "BR" -> 🇧🇷
export const flag = (cc: string | null | undefined) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...Array.from(cc).map((c) => 0x1f1e6 + c.charCodeAt(0) - 65)) : "");
export const shortOrg = (o: string | null | undefined, n = 28) => (!o ? "" : o.length > n ? o.slice(0, n - 1) + "…" : o);
