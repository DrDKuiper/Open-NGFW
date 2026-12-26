import type { Rule } from "@/lib/policy";

// Condições avançadas de uma regra. Ficam no campo livre "schedule" da própria regra, como "gk1:{json}"; quem confere e
// aplica é o fix/ruleextra.py (mesmas chaves e mesmos limites).
export type Rate = { n: number; per: "second" | "minute" | "hour" | "day"; burst: number; by: "all" | "src" | "dst" | "pair" };
export type Extra = {
  inInv?: true; outInv?: true; sportInv?: true; dportInv?: true; src?: string[]; dst?: string[]; sport?: string[]; dport?: string[]; proto?: number; mac?: string[]; dscp?: number; len?: [number, number]; ttl?: ["eq" | "ne" | "lt" | "gt", number];
  mss?: [number, number]; icmp?: string; opt?: string; via?: "nat" | "direct"; conns?: [number, number]; rate?: Rate; time?: { from: string; to: string; days: number[] };
};
type T = (s: string, v?: Record<string, string | number>) => string;
const TAG = "gk1:";
export const readExtra = (r: Pick<Rule, "schedule">): Extra => { const s = typeof r.schedule === "string" ? r.schedule : ""; if (!s.startsWith(TAG)) return {}; try { return JSON.parse(s.slice(TAG.length)) as Extra; } catch { return {}; } };
export const writeExtra = (x: Extra) => (Object.keys(x).length ? TAG + JSON.stringify(x) : "always");

export const PROTOS: [number, string][] = [[2, "IGMP"], [4, "IPIP"], [33, "DCCP"], [41, "IPv6 (6in4)"], [46, "RSVP"], [47, "GRE"], [50, "IPsec ESP"], [51, "IPsec AH"], [89, "OSPF"], [97, "EtherIP"], [103, "PIM"], [112, "VRRP"], [115, "L2TPv3"], [132, "SCTP"], [136, "UDPLite"], [137, "MPLS"]];
export const protoName = (n: number) => PROTOS.find((p) => p[0] === n)?.[1] ?? `IP ${n}`;
export const DSCP: [number, string][] = [[0, "CS0 (0)"], [8, "CS1 (8)"], [10, "AF11 (10)"], [12, "AF12 (12)"], [14, "AF13 (14)"], [16, "CS2 (16)"], [18, "AF21 (18)"], [20, "AF22 (20)"], [22, "AF23 (22)"], [24, "CS3 (24)"], [26, "AF31 (26)"], [28, "AF32 (28)"], [30, "AF33 (30)"], [32, "CS4 (32)"], [34, "AF41 (34)"], [36, "AF42 (36)"], [38, "AF43 (38)"], [40, "CS5 (40)"], [46, "EF (46)"], [48, "CS6 (48)"], [56, "CS7 (56)"]];
export const ICMP: [string, string][] = [["echo-request", "Ping request"], ["echo-reply", "Ping reply"], ["destination-unreachable", "Destination unreachable"], ["time-exceeded", "Time exceeded (traceroute)"], ["parameter-problem", "Parameter problem"], ["redirect", "Redirect"], ["timestamp-request", "Timestamp request"]];
export const OPTS: [string, string][] = [["lsrr", "Loose source routing"], ["ssrr", "Strict source routing"], ["rr", "Record route"], ["ra", "Router alert"]];
export const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
export const TTL_OP = { eq: "equal to", ne: "different from", lt: "less than", gt: "greater than" } as const;
export const BY = { all: "for the whole rule", src: "per source address", dst: "per destination address", pair: "per source and destination pair" } as const;
export const PER = { second: "per second", minute: "per minute", hour: "per hour", day: "per day" } as const;

const range = ([a, b]: [number, number]) => (a === b ? `${a}` : `${a}–${b}`);
export const timeText = (x: NonNullable<Extra["time"]>, t: T) => {
  const d = [...x.days].sort(); const days = d.length === 7 ? t("every day") : d.join() === "1,2,3,4,5" ? t("Mon to Fri") : d.map((i) => t(DAYS[i])).join(", ");
  return `${days}, ${x.from === x.to ? t("all day") : t(x.to < x.from ? "{a} to {b} of the next day" : "{a} to {b}", { a: x.from, b: x.to })}`;
};
// Frases do que ainda limita a regra, além de zonas, endereços, protocolo e portas.
export function describe(x: Extra, action: Rule["action"], t: T): string[] {
  const out: string[] = [], over = action !== "Allow";
  if (x.time) out.push(timeText(x.time, t));
  if (x.conns) out.push(t(over ? "above {n} simultaneous connections per {w}" : "up to {n} simultaneous connections per {w}", { n: x.conns[0], w: x.conns[1] === 32 ? t("source address") : `/${x.conns[1]}` }));
  if (x.rate) out.push(t(over ? "above {n} new connections {p}, {w}" : "up to {n} new connections {p}, {w}", { n: x.rate.n, p: t(PER[x.rate.per]), w: t(BY[x.rate.by]) }));
  if (x.via) out.push(t(x.via === "nat" ? "only what arrived through a port publication (DNAT)" : "only what did not come through a port publication"));
  if (x.mac) out.push(`MAC ${x.mac.map((m) => (m.startsWith("@") ? `${t("List")} ${m.slice(1)}` : m)).join(", ")}`);
  if (x.icmp) out.push(`ICMP: ${t(ICMP.find((i) => i[0] === x.icmp)?.[1] ?? x.icmp)}`);
  if (x.dscp !== undefined) out.push(`DSCP ${DSCP.find((d) => d[0] === x.dscp)?.[1] ?? x.dscp}`);
  if (x.ttl) out.push(`TTL ${t(TTL_OP[x.ttl[0]])} ${x.ttl[1]}`);
  if (x.len) out.push(`${t("Packet size")} ${range(x.len)} bytes`);
  if (x.mss) out.push(`TCP MSS ${range(x.mss)}`);
  if (x.opt) out.push(`${t("IP option")}: ${t(OPTS.find((o) => o[0] === x.opt)?.[1] ?? x.opt)}`);
  return out;
}

// ---- formulário: os números ficam como texto enquanto são digitados
export type Raw = {
  inInv: boolean; outInv: boolean; sportInv: boolean; dportInv: boolean; proto?: string; mac?: string[]; dscp?: string; len?: [string, string]; ttl?: ["eq" | "ne" | "lt" | "gt", string];
  mss?: [string, string]; icmp?: string; opt?: string; via?: "nat" | "direct"; conns?: [string, string]; rate?: { n: string; per: Rate["per"]; burst: string; by: Rate["by"] }; time?: { from: string; to: string; days: number[] };
};
export const toRaw = (x: Extra): Raw => ({
  icmp: x.icmp, opt: x.opt, via: x.via, time: x.time, mac: x.mac, inInv: !!x.inInv, outInv: !!x.outInv, sportInv: !!x.sportInv, dportInv: !!x.dportInv, proto: x.proto === undefined ? undefined : String(x.proto), dscp: x.dscp === undefined ? undefined : String(x.dscp),
  len: x.len && [String(x.len[0]), String(x.len[1])], mss: x.mss && [String(x.mss[0]), String(x.mss[1])], ttl: x.ttl && [x.ttl[0], String(x.ttl[1])], conns: x.conns && [String(x.conns[0]), String(x.conns[1])],
  rate: x.rate && { ...x.rate, n: String(x.rate.n), burst: String(x.rate.burst) },
});
export type Tab = "general" | "advanced" | "limits" | "action" | "stats";
export class FieldError extends Error { constructor(public tab: Tab, message: string, public vars?: Record<string, string | number>) { super(message); } }
type Ctx = { protocol: Rule["protocol"]; direction: Rule["direction"]; from: boolean; to: boolean; sport: boolean; dport: boolean; nat: boolean };
// O que não se aplica ao protocolo ou ao sentido escolhido some da tela e também não é gravado.
export function fromRaw(r: Raw, c: Ctx): Extra {
  const x: Extra = {};
  const int = (tab: Tab, label: string, s: string, a: number, b: number) => { const n = /^\d+$/.test(s.trim()) ? Number(s) : NaN; if (!(n >= a && n <= b)) throw new FieldError(tab, "{f}: enter a number from {a} to {b}.", { f: label, a, b }); return n; };
  const span = (label: string, v: [string, string], b: number): [number, number] => { const s: [number, number] = [int("advanced", label, v[0], 0, b), int("advanced", label, v[1], 0, b)]; if (s[0] > s[1]) throw new FieldError("advanced", "{f}: the first number must not be greater than the second.", { f: label }); return s; };
  const ports = c.protocol === "TCP" || c.protocol === "UDP";
  if (r.inInv && c.from && c.direction !== "Outbound") x.inInv = true;
  if (r.outInv && c.to && c.direction !== "Inbound") { if (c.nat) throw new FieldError("general", "“Everything except” in the destination zone cannot be combined with NAT."); x.outInv = true; }
  if (r.sportInv && ports && c.sport) x.sportInv = true;
  if (r.dportInv && ports && c.dport) x.dportInv = true;
  if (c.protocol === "Any" && r.proto !== undefined) x.proto = int("general", "Protocol number", r.proto, 0, 255);
  if (r.mac !== undefined && c.direction !== "Outbound") { if (!r.mac.length) throw new FieldError("advanced", "Invalid MAC address. Example: 00:1a:2b:3c:4d:5e"); x.mac = r.mac; }
  if (r.dscp !== undefined) x.dscp = int("advanced", "DSCP", r.dscp, 0, 63);
  if (r.len) x.len = span("Packet size", r.len, 65535);
  if (r.ttl) x.ttl = [r.ttl[0], int("advanced", "TTL", r.ttl[1], 0, 255)];
  if (r.mss && c.protocol === "TCP") x.mss = span("TCP MSS", r.mss, 65535);
  if (r.icmp && c.protocol === "ICMP") x.icmp = r.icmp;
  if (r.opt) x.opt = r.opt;
  if (r.via && c.direction === "Both") x.via = r.via;
  if (r.conns) x.conns = [int("limits", "Simultaneous connections", r.conns[0], 1, 65535), int("limits", "Simultaneous connections", r.conns[1], 8, 32)];
  if (r.rate) x.rate = { ...r.rate, n: int("limits", "New connections", r.rate.n, 1, 1_000_000), burst: int("limits", "Initial burst", r.rate.burst, 1, 1_000_000) };
  if (r.time) { const ok = (s: string) => /^([01]\d|2[0-3]):[0-5]\d$/.test(s); if (!ok(r.time.from) || !ok(r.time.to)) throw new FieldError("limits", "Enter the start and end times."); if (!r.time.days.length) throw new FieldError("limits", "Choose at least one day."); x.time = { ...r.time, days: [...r.time.days].sort() }; }
  return x;
}
