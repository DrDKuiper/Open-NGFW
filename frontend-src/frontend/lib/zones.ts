"use client";

import { useEffect, useState } from "react";
import { http } from "@/lib/http";
import { Reg } from "@/lib/interfaces";
import { Zone, loadZones } from "@/lib/policy";

// Placas existentes no gateway, com o nome dado em Rede > Interfaces. Serve aos formulários (lista) e às tabelas (nome legível).
export function useZones(on = true) {
  const [zones, setZones] = useState<Zone[] | null>(null);
  useEffect(() => { if (on) loadZones().then(setZones).catch(() => setZones([])); }, [on]);
  const name = (iface: string) => { const z = zones?.find((x) => x.iface === iface); return z && z.alias !== iface ? `${z.alias} (${iface})` : iface; };
  return { zones, name };
}
export const zoneLabel = (z: Zone) => [z.alias !== z.iface ? `${z.alias} (${z.iface})` : z.iface, z.ipv4[0], z.zone !== "—" ? z.zone : ""].filter(Boolean).join(" · ");

// ---- zonas: três de fábrica e as criadas em Rede > Zonas (settings/zones.json). A zona de cada placa é a "função" dela no
// cadastro. A regra guarda o nome da zona no lugar da placa, e o firewall.py troca pelas placas ao aplicar.
export type ZoneDef = { name: string; about: string; builtin?: boolean };
export const BUILTIN: ZoneDef[] = [
  { name: "LAN", about: "Trusted internal networks.", builtin: true }, { name: "WAN", about: "Internet links. Nothing should enter from here without a rule.", builtin: true },
  { name: "DMZ", about: "Servers published to the internet, separated from the internal network.", builtin: true },
  { name: "VPN", about: "Túneis VPN (WireGuard, OpenVPN, Tailscale).", builtin: true },
];
export const ZONE_NAME = /^[A-Z][A-Z0-9_-]{0,14}$/;
// "Rede Filial" -> REDE-FILIAL: o nftables só aceita nomes curtos e sem espaço
export const toZoneName = (s: string) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toUpperCase().replace(/\s+/g, "-").replace(/[^A-Z0-9_-]/g, "").slice(0, 15);
export async function loadZoneDefs(): Promise<ZoneDef[]> {
  const r = await fetch("/intel/settings/zones", { cache: "no-store" }); if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return [...BUILTIN, ...((await r.json()) as { zones: ZoneDef[] }).zones];
}
export async function saveZoneDefs(all: ZoneDef[]) {
  const r = await fetch("/intel/settings/zones", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ zones: all.filter((z) => !z.builtin) }) });
  if (!r.ok) throw new Error(((await r.json().catch(() => null)) as { error?: string } | null)?.error ?? `HTTP ${r.status}`);
}
export async function moveIface(iface: string, zone: string) {
  const reg = (await http<Reg[]>("/network/interfaces")).find((x) => x.name === iface); if (!reg) throw new Error(iface);
  await http(`/network/interfaces/${reg.id}`, { method: "PUT", body: JSON.stringify({ ...reg, role: zone }) });
}
// nome de um campo "interface" de regra: zona inteira, uma placa ou qualquer
export const specName = (spec: string | null | undefined, zones: Zone[], any: string) => { if (!spec || /^any$/i.test(spec)) return any; const z = zones.find((x) => x.iface === spec); return z ? `${z.zone} · ${z.alias}` : spec; };
