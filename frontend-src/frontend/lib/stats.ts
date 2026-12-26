"use client";

import { useCallback, useEffect, useState } from "react";

export type Link = { ok: boolean; sla_ok?: boolean; degraded?: boolean; loss?: number; rtt?: number | null; jitter?: number | null; since: number };
export type Tail = { state: string | null; auth_url: string | null; ips: string[]; name: string; routes_ok: string[]; peers: { name: string; ip: string; online: boolean; os: string; rx: number; tx: number }[] };
export type ExtRule = { source: string; chain: "input" | "forward" | "nat"; action: "allow" | "deny" | "nat"; label: string; in_if: string; out_if: string; src: string; dst: string; service: string; packets: number; bytes: number };
export type Stats = {
  at: number; fresh: boolean; counters: Record<string, [number, number]>; ext_rules?: ExtRule[]; since?: Record<string, number>; links: Record<string, Link>; units: Record<string, string>;
  vpn: { wireguard: Record<string, { endpoint: string | null; handshake: number; rx: number; tx: number }>; openvpn: { name: string; endpoint: string; ip: string; rx: number; tx: number; since: number }[]; tailscale: Tail | null };
};
export function useStats(every = 5000) {
  const [stats, setStats] = useState<Stats | null>(null);
  const reload = useCallback(() => fetch("/intel/stats", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then((d) => setStats(d)).catch(() => {}), []);
  useEffect(() => { reload(); const i = setInterval(reload, every); return () => clearInterval(i); }, [reload, every]);
  return { stats, reload };
}
export async function resetCounters(id: string) {
  const r = await fetch("/intel/stats", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ reset: id }) });
  if (!r.ok) throw new Error((await r.json().catch(() => null))?.error ?? `HTTP ${r.status}`);
}
export const size = (n?: number | null) => (n == null ? "—" : n >= 1e12 ? `${(n / 1e12).toFixed(2)} TB` : n >= 1e9 ? `${(n / 1e9).toFixed(2)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} kB` : `${n} B`);
export const natTag = (id: string) => `n${id.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12)}`;
