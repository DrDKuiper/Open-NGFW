import { http } from "@/lib/http";
import { loadInterfaces } from "@/lib/interfaces";
import { Extra, readExtra } from "@/lib/rule-extra";
import { Kind, List, loadLists, resolve } from "@/lib/lists";

export type Direction = "Inbound" | "Outbound" | "Both";
export type Rule = {
  id: string; name: string; action: "Allow" | "Deny" | "Drop"; protocol: "TCP" | "UDP" | "ICMP" | "Any"; source_ip: string | null; destination_ip: string | null;
  source_port: number | null; destination_port: number | null; direction: Direction; enabled: boolean; priority: number; in_interface: string | null; out_interface: string | null;
  src_port_spec: string | null; dst_port_spec: string | null; nat_enabled: boolean; log_traffic: boolean; rate_limit: string | null; gateway: string | null; comment: string | null;
  source_invert: boolean; destination_invert: boolean; schedule?: string | null; [k: string]: unknown;
};
export type Nat = {
  id: string; nat_type: "SNAT" | "DNAT" | "OneToOne"; original_ip: string; translated_ip: string; original_port: number | null; translated_port: number | null; protocol: string; enabled: boolean;
  comment: string | null; interface: string | null; source_ip: string | null; original_port_spec: string | null; translated_port_spec: string | null; log_enabled: boolean; [k: string]: unknown;
};
export type Zone = { iface: string; alias: string; zone: string; ipv4: string[]; uplink: boolean; soft: boolean };
export type Objects = { addr: { name: string; address_type: string; value: string }[]; svc: { name: string; protocol: string; dst_port: string | null }[]; lists: List[] };

// Direção como o backend a traduz para as cadeias do nftables: Both = forward, Inbound = input, Outbound = output.
export const SCOPE: Record<Direction, string> = { Both: "Through the gateway", Inbound: "To the gateway itself", Outbound: "From the gateway itself" };
export const ACTION: Record<Rule["action"], string> = { Allow: "Allow", Deny: "Reject", Drop: "Drop" };

export const loadRules = async () => (await http<Rule[]>("/rules")).sort((a, b) => a.priority - b.priority || Number(a.id) - Number(b.id));
export async function loadZones(): Promise<Zone[]> {
  const { sys, regs } = await loadInterfaces();
  return sys.interfaces.map((n) => { const r = regs.find((x) => x.name === n.name); return { iface: n.name, alias: r?.alias || n.name, zone: r?.role || "—", ipv4: n.ipv4, uplink: !!n.gateway, soft: n.kind === "software" }; });
}
export async function loadObjects(): Promise<Objects> {
  const [addr, svc, lists] = await Promise.all([http<Objects["addr"]>("/firewall/address-objects").catch(() => []), http<Objects["svc"]>("/firewall/service-objects").catch(() => []), loadLists().catch(() => [])]);
  return { addr, svc, lists };
}
// itens de cada campo: um só fica no campo do backend; vários ou listas ficam nas condições extras
const isAny = (s?: string | null) => !s || !s.trim() || /^(any|\*)$/i.test(s.trim());
const parts = (s?: string | null) => (isAny(s) ? [] : (s as string).split(",").map((x) => x.trim()).filter(Boolean));
export const srcOf = (r: Rule) => readExtra(r).src ?? (isAny(r.source_ip) ? [] : [(r.source_ip as string).trim()]);
export const dstOf = (r: Rule) => readExtra(r).dst ?? (isAny(r.destination_ip) ? [] : [(r.destination_ip as string).trim()]);
export const portsOf = (r: Rule) => readExtra(r).dport ?? parts(r.dst_port_spec || (r.destination_port ? String(r.destination_port) : ""));
export const sportsOf = (r: Rule) => readExtra(r).sport ?? parts(r.src_port_spec || (r.source_port ? String(r.source_port) : ""));
export const show = (items: string[]) => items.map((x) => x.replace(/^@/, "")).join(",");
export const portOf = (r: Rule) => show(portsOf(r));

// ---- simulação: qual regra decide um pacote. Mesma ordem e mesmos critérios do conjunto exportado (só IPv4).
const toInt = (ip: string) => { const parts = ip.split("."); return parts.length === 4 && parts.every((s) => /^\d{1,3}$/.test(s) && Number(s) <= 255) ? parts.reduce((a, b) => a * 256 + Number(b), 0) : null; };
export function inSpec(ip: string, spec: string): boolean | null {
  const n = toInt(ip); if (n === null) return null;
  if (spec.includes(",")) { const r = spec.split(",").map((s) => inSpec(ip, s.trim())); return r.includes(true) ? true : r.includes(null) ? null : false; }
  if (spec.includes("-")) { const [a, b] = spec.split("-").map((x) => toInt(x.trim())); return a === null || b === null ? null : n >= a && n <= b; }
  const [net, len = "32"] = spec.split("/"); const b = toInt(net); const l = Number(len);
  if (b === null || !(l >= 0 && l <= 32)) return null;
  const size = 2 ** (32 - l); return Math.floor(n / size) === Math.floor(b / size);
}
const inPorts = (port: number, spec: string) => spec.split(",").some((s) => { const [a, b = a] = s.trim().split(/[-:]/).map(Number); return port >= a && port <= b; });
export type Probe = { src: string; dst: string; protocol: "TCP" | "UDP" | "ICMP"; port: number | null };
export type Verdict = { direction: Direction; from: Zone | null; to: Zone | null; rule: Rule | null; action: Rule["action"]; unsure: Rule | null; also?: { x: Extra; sport: string } };
// a regra cita uma placa ou uma zona inteira
const inZone = (spec: string | null, z: Zone | null) => !!z && (spec === z.iface || spec === z.zone);
type Side = { direction: Direction; from: Zone | null; to: Zone | null };
// null = a regra cita um nome que só o gateway resolve
function matches(r: Rule, p: Probe, { direction, from, to }: Side, obj: Objects): boolean | null {
  if (!r.enabled || r.direction !== direction) return false;
  const { inInv, outInv, dportInv, proto } = readExtra(r);
  const spec = (toks: string[], kind: Kind) => { const v = toks.map((x) => resolve(x, kind, obj)); return v.some((x) => !x) ? null : v.flat().join(","); };
  if (r.protocol !== "Any" ? r.protocol !== p.protocol : proto !== undefined && proto !== { TCP: 6, UDP: 17, ICMP: 1 }[p.protocol]) return false;
  if (!isAny(r.in_interface) && direction !== "Outbound" && inZone(r.in_interface, from) === !!inInv) return false;
  if (!isAny(r.out_interface) && direction !== "Inbound" && inZone(r.out_interface, to) === !!outInv) return false;
  const dp = r.protocol !== "ICMP" ? spec(portsOf(r), "port") : "";
  if (r.protocol !== "ICMP" && dp && (p.port === null || inPorts(p.port, dp) === !!dportInv)) return false;
  const hit = (ip: string, toks: string[], inv: boolean) => { if (!toks.length) return true; const s = spec(toks, "ip"), m = s === null ? null : inSpec(ip, s); return m === null ? null : m !== inv; };
  const a = dp === null ? null : hit(p.src, srcOf(r), r.source_invert), b = hit(p.dst, dstOf(r), r.destination_invert);
  return a === false || b === false ? false : a === null || b === null ? null : true;
}
const limits = (r: Rule) => {
  const { inInv, outInv, sportInv, dportInv, proto, src, dst, sport, dport, ...x } = readExtra(r);
  return { x: x as Extra, sport: !sportsOf(r).length || (r.protocol !== "TCP" && r.protocol !== "UDP") ? "" : `${sportInv ? "≠ " : ""}${show(sportsOf(r))}` };
};
export function simulate(p: Probe, rules: Rule[], zones: Zone[], obj: Objects): Verdict | null {
  if (toInt(p.src) === null || toInt(p.dst) === null) return null;
  const own = (ip: string) => zones.some((z) => z.ipv4.some((a) => a.split("/")[0] === ip));
  const via = (ip: string) => zones.find((z) => z.ipv4.some((a) => inSpec(ip, a))) ?? zones.find((z) => z.uplink) ?? null;
  const direction: Direction = own(p.dst) ? "Inbound" : own(p.src) ? "Outbound" : "Both";
  const side = { direction, from: direction === "Outbound" ? null : via(p.src), to: direction === "Inbound" ? null : via(p.dst) };
  for (const r of rules) {
    const m = matches(r, p, side, obj);
    if (m === null) return { ...side, rule: null, action: "Drop", unsure: r };
    if (m) return { ...side, rule: r, action: r.action, unsure: null, also: limits(r) };
  }
  return { ...side, rule: null, action: direction === "Outbound" ? "Allow" : "Drop", unsure: null };
}

// ---- máquina do tempo: o que mudaria nas conexões já registradas se as regras fossem outras.
export type Past = { src: string; dst: string; dport: number; proto: string; in: string; out: string; sub: "allowed" | "denied"; n: number; last: number };
export type Change = Past & { before: string; after: string };
export type Replay = { total: number; conns: number; since: number; cut: Change[]; opened: Change[]; maybe: Change[]; agree: number };
// Tudo o que pode acontecer: uma regra com horário, limite, MAC… pode valer ou não, então a busca segue para as próximas.
function outcomes(p: Probe, side: Side, rules: Rule[], obj: Objects): { ok: Set<boolean>; by: string } {
  const ok = new Set<boolean>(); let by = "";
  for (const r of rules) {
    const m = matches(r, p, side, obj); if (m === false) continue;
    by ||= r.name; ok.add(r.action === "Allow");
    const l = limits(r); if (m && !Object.keys(l.x).length && !l.sport) return { ok, by };
  }
  ok.add(side.direction === "Outbound"); return { ok, by };
}
export function replay(past: Past[], now: Rule[], next: Rule[], zones: Zone[], obj: Objects): Replay {
  const z = (i: string) => zones.find((x) => x.iface === i) ?? null, out: Replay = { total: past.length, conns: 0, since: 0, cut: [], opened: [], maybe: [], agree: 0 };
  let known = 0, same = 0;
  for (const c of past) {
    const p: Probe = { src: c.src, dst: c.dst, protocol: c.proto as Probe["protocol"], port: c.proto === "ICMP" ? null : c.dport };
    const side: Side = { direction: !c.out ? "Inbound" : !c.in ? "Outbound" : "Both", from: z(c.in), to: z(c.out) };
    const a = outcomes(p, side, now, obj), b = outcomes(p, side, next, obj), row = { ...c, before: a.by, after: b.by };
    out.conns += c.n;
    if (a.ok.size === 1) { known += c.n; if (a.ok.has(true) === (c.sub === "allowed")) same += c.n; }
    if (a.ok.size === b.ok.size && Array.from(a.ok).every((v) => b.ok.has(v))) continue;
    (a.ok.size > 1 || b.ok.size > 1 ? out.maybe : b.ok.has(true) ? out.opened : out.cut).push(row);
  }
  out.agree = known ? Math.floor((100 * same) / known) : 0;
  return out;
}
