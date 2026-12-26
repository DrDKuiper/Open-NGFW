import { http } from "@/lib/http";

export type Mode = "keep" | "static" | "dhcp" | "off" | "auto";
export type Fam = { mode: Mode; address: string; gateway: string; dns: string };
export type Saved = { ipv4: Fam | null; ipv6: Fam | null; bandwidth_down: number | null; bandwidth_up: number | null };
export type Nic = { name: string; mac: string; mtu: number | null; up: boolean; carrier: boolean; speed: number | null; driver: string | null; kind: "virtual" | "physical" | "software" | "vpn"; rx: number; tx: number; errors: number; dropped: number; rx_packets: number; tx_packets: number; ipv4: string[]; ipv6: string[]; gateway: string | null; gateway6: string | null; management: boolean; saved: Saved | null };
export type Sys = { hypervisor: string; machine: string; interfaces: Nic[]; pending: { deadline: number; url: string } | null };
export type Reg = { id: number; name: string; alias: string | null; role: string | null; [k: string]: unknown };

export async function loadInterfaces(): Promise<{ sys: Sys; regs: Reg[] }> {
  // o cadastro do backend vem primeiro: a leitura dele inclui no banco as placas novas com endereço
  const regs = await http<Reg[]>("/network/interfaces");
  const r = await fetch("/intel/interfaces", { cache: "no-store" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return { sys: await r.json(), regs };
}
export const bits = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} Mb/s` : `${Math.round(n / 1e3)} kb/s`);
export const maskOf = (prefix: number) => [0, 1, 2, 3].map((i) => 256 - 2 ** (8 - Math.max(0, Math.min(8, prefix - i * 8)))).join(".");
type T = (key: string, vars?: Record<string, string | number>) => string;
export function kindLabel(n: Nic, hypervisor: string, t: T) {
  if (n.kind === "vpn") return n.driver === "wireguard" ? "VPN virtual (WireGuard)" : n.driver === "openvpn" ? "VPN virtual (OpenVPN)" : n.driver === "tailscale" ? "VPN virtual (Tailscale)" : "VPN virtual";
  if (n.kind === "virtual") return t("Virtual ({hv})", { hv: hypervisor === "xen" ? "Xen" : hypervisor });
  if (n.kind === "software") return t("Software (bridge/VLAN)");
  return hypervisor !== "none" ? t("Physical (passed to the VM)") : t("Physical");
}
