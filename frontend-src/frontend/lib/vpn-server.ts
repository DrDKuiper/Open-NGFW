import { DEFAULTS, NAME, Vpn } from "@/lib/vpn";
import { readSettings } from "@/lib/settings-server";

const s = (v: unknown, n = 253) => (typeof v === "string" ? v.trim().slice(0, n) : "");
const port = (v: unknown, d: number) => { const n = Math.round(Number(v)); return n >= 1 && n <= 65535 ? n : d; };
const list = (v: unknown, n = 50) => (Array.isArray(v) ? v.map((x) => s(x, 60)).filter(Boolean).slice(0, n) : []);
/** Normaliza o que veio do navegador; a validação que vale é a do vpn.py, como root. */
export function shape(b: Partial<Record<keyof Vpn, Record<string, unknown>>>, old: Vpn): Vpn {
  const w = b.wireguard ?? {}, o = b.openvpn ?? {}, t = b.tailscale ?? {};
  const peers = Array.isArray(w.peers) ? (w.peers as Record<string, unknown>[]).slice(0, 500) : [];
  const users = Array.isArray(o.users) ? (o.users as Record<string, unknown>[]).slice(0, 500) : [];
  return {
    wireguard: { enabled: w.enabled === true, port: port(w.port, 51820), network: s(w.network, 40) || DEFAULTS.wireguard.network, endpoint: s(w.endpoint), allow_lan: w.allow_lan !== false, allow_internet: w.allow_internet === true,
      // a chave pré-compartilhada nunca volta ao navegador: é reaproveitada do que já estava salvo
      peers: peers.filter((p) => NAME.test(s(p.name))).map((p) => { const pk = s(p.pubkey, 64); return { name: s(p.name), type: p.type === "site" ? "site" : "client", pubkey: pk, psk: old.wireguard.peers.find((x) => x.pubkey === pk)?.psk, ip: s(p.ip, 40), networks: list(p.networks), endpoint: s(p.endpoint), enabled: p.enabled !== false }; }) },
    openvpn: { enabled: o.enabled === true, port: port(o.port, 1194), proto: o.proto === "tcp" ? "tcp" : "udp", network: s(o.network, 40) || DEFAULTS.openvpn.network, endpoint: s(o.endpoint), allow_lan: o.allow_lan !== false, allow_internet: o.allow_internet === true, users: users.filter((u) => NAME.test(s(u.name))).map((u) => ({ name: s(u.name), enabled: u.enabled !== false })) },
    tailscale: { enabled: t.enabled === true, routes: list(t.routes), exit_node: t.exit_node === true },
  };
}
export async function readVpn(): Promise<Vpn> {
  const v = await readSettings<Partial<Vpn>>("vpn", {});
  return { wireguard: { ...DEFAULTS.wireguard, ...v.wireguard }, openvpn: { ...DEFAULTS.openvpn, ...v.openvpn }, tailscale: { ...DEFAULTS.tailscale, ...v.tailscale } };
}
export const publicView = (v: Vpn): Vpn => ({ ...v, wireguard: { ...v.wireguard, peers: v.wireguard.peers.map(({ psk, ...p }) => ({ ...p, has_psk: !!psk })) } });
