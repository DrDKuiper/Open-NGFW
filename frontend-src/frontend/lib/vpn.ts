export type Peer = { name: string; type: "client" | "site"; pubkey: string; psk?: string; has_psk?: boolean; ip: string; networks: string[]; endpoint: string; enabled: boolean };
export type Wg = { enabled: boolean; port: number; network: string; endpoint: string; allow_lan: boolean; allow_internet: boolean; peers: Peer[] };
export type Ovpn = { enabled: boolean; port: number; proto: "udp" | "tcp"; network: string; endpoint: string; allow_lan: boolean; allow_internet: boolean; users: { name: string; enabled: boolean }[] };
export type Ts = { enabled: boolean; routes: string[]; exit_node: boolean };
export type Vpn = { wireguard: Wg; openvpn: Ovpn; tailscale: Ts };
export const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;
export const DEFAULTS: Vpn = {
  wireguard: { enabled: false, port: 51820, network: "10.66.0.0/24", endpoint: "", allow_lan: true, allow_internet: false, peers: [] },
  openvpn: { enabled: false, port: 1194, proto: "udp", network: "10.67.0.0/24", endpoint: "", allow_lan: true, allow_internet: false, users: [] },
  tailscale: { enabled: false, routes: [], exit_node: false },
};
