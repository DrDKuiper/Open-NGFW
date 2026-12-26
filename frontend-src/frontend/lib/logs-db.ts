import { promises as fs } from "fs";
import { Ev, Filt, MODS } from "@/lib/logs";

// Histórico de logs no ClickHouse (gravado pelo gk-log-ingest). O painel usa um usuário só de leitura e passa tudo por parâmetro.
const URL_ = process.env.GK_CLICKHOUSE_URL || "http://127.0.0.1:8123";
const TABLE = "gk.events";
let key: string | null = null;

async function rows<T>(query: string, params: Record<string, string | number> = {}): Promise<T[]> {
  key ??= (await fs.readFile(process.env.GK_CLICKHOUSE_KEY_FILE || "/etc/gk-ngfw-logs/read.key", "utf8")).trim();
  const qs = new URLSearchParams(Object.entries(params).map(([k, v]) => [`param_${k}`, String(v).replace(/\\/g, "\\\\").replace(/\t/g, "\\t").replace(/\n/g, "\\n")]));
  const r = await fetch(`${URL_}/?${qs}`, { method: "POST", body: `${query} FORMAT JSONEachRow`, cache: "no-store", headers: { "X-ClickHouse-User": "gk_read", "X-ClickHouse-Key": key }, signal: AbortSignal.timeout(20_000) });
  const text = await r.text();
  if (!r.ok) { if (r.status === 401 || r.status === 403) key = null; throw new Error(text.slice(0, 200)); }
  return text.split("\n").filter(Boolean).map((l) => JSON.parse(l) as T);
}

export type Span = { mod: string; q: string; since: number; until: number };
export const isIp = (q: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(q);
const TEXT = new Set(["src", "dst", "proto", "user", "text"]);

export async function history(w: Span & { before?: number; filters?: Filt[] }, limit: number): Promise<Ev[]> {
  const cond: string[] = []; const p: Record<string, string | number> = { limit };
  if (w.mod !== "all" && MODS.some((m) => m.id === w.mod)) { cond.push("mod = {mod:String}"); p.mod = w.mod; }
  if (w.since) { cond.push("t >= fromUnixTimestamp64Milli({since:Int64}, 'UTC')"); p.since = Math.floor(w.since); }
  const top = Math.min(w.until || Infinity, w.before || Infinity);
  if (Number.isFinite(top)) { cond.push("t <= fromUnixTimestamp64Milli({top:Int64}, 'UTC')"); p.top = Math.floor(top); }
  if (w.q) {
    p.q = w.q;
    cond.push(isIp(w.q) ? "(src = {q:String} OR dst = {q:String})" : "positionCaseInsensitiveUTF8(concat(src, ' ', dst, ' ', toString(sport), ' ', toString(dport), ' ', proto, ' ', text, ' ', rule, ' ', user, ' ', `in`, ' ', `out`), {q:String}) > 0");
  }
  (w.filters ?? []).slice(0, 10).forEach((f, i) => {
    const not = f.op === "not" ? "NOT " : "";
    if (f.col === "sub") { p[`f${i}`] = f.value; cond.push(`${not}has(splitByChar(',', {f${i}:String}), sub)`); }
    else if (TEXT.has(f.col)) { p[`f${i}`] = f.value; cond.push(`${not}(positionCaseInsensitiveUTF8(${f.col}, {f${i}:String}) > 0)`); }
    else if (f.col === "sport" || f.col === "dport") { p[`f${i}`] = f.value; cond.push(`${not}(position(toString(${f.col}), {f${i}:String}) > 0)`); }
  });
  const out = await rows<Record<string, string | number>>(`SELECT toUnixTimestamp64Milli(t) AS ms, id, mod, sub, src, dst, sport, dport, proto, \`in\`, \`out\`, rule, text, user, bytes, severity, via FROM ${TABLE} ${cond.length ? `WHERE ${cond.join(" AND ")}` : ""} ORDER BY t DESC LIMIT {limit:UInt32}`, p);
  // vazio no banco = campo ausente no registro
  return out.map(({ ms, ...r }) => ({ ...Object.fromEntries(Object.entries(r).filter(([, v]) => v !== "" && v !== 0)), t: Number(ms) }) as unknown as Ev);
}

export async function storage(): Promise<{ first: number; rows: number; bytes: number } | null> {
  try {
    const [db, table] = TABLE.split(".");
    const [r] = await rows<{ first: number; n: number; b: number }>(`SELECT (SELECT toUnixTimestamp64Milli(min(t)) FROM ${TABLE}) AS first, sum(rows) AS n, sum(bytes_on_disk) AS b FROM system.parts WHERE active AND database = {db:String} AND table = {table:String}`, { db, table });
    return r && r.n ? { first: Number(r.first), rows: Number(r.n), bytes: Number(r.b) } : null;
  } catch { return null; }
}

// Origens públicas que o firewall deixou entrar, para a prévia do bloqueio por país.
export type Inbound = { src: string; n: number; last: number; ports: number[] };
export async function inbound(days: number): Promise<Inbound[]> {
  const out = await rows<{ src: string; n: string | number; last: string | number; ports: number[] }>(
    `SELECT src, uniqExact(id) AS n, max(toUnixTimestamp64Milli(t)) AS last, arraySlice(arraySort(groupUniqArray(20)(dport)), 1, 8) AS ports FROM ${TABLE}
     WHERE t >= now64(3, 'UTC') - toIntervalDay({days:UInt16}) AND mod = 'firewall' AND sub = 'allowed' AND match(src, '^[0-9.]+$')
       AND NOT arrayExists(c -> isIPAddressInRange(src, c), ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3', '0.0.0.0/8'])
     GROUP BY src ORDER BY n DESC LIMIT 2000`, { days });
  return out.map((r) => ({ src: r.src, n: Number(r.n), last: Number(r.last), ports: r.ports.map(Number) }));
}

// Endereços públicos que bateram na internet do gateway: o que entrou, o que foi barrado e por qual proteção.
export type Knock = { src: string; inn: number; cut: number; ids: number; first: number; last: number; ports: number[]; rules: string[] };
export async function knocks(days: number): Promise<Knock[]> {
  const out = await rows<Record<keyof Knock, unknown>>(
    `SELECT src, uniqExactIf(id, sub = 'allowed') AS inn, uniqExactIf(id, sub = 'denied') AS cut, uniqExactIf(id, mod = 'ips') AS ids, min(toUnixTimestamp64Milli(t)) AS first, max(toUnixTimestamp64Milli(t)) AS last,
       arraySort(groupUniqArray(12)(dport)) AS ports, groupUniqArrayIf(6)(rule, sub = 'denied') AS rules FROM ${TABLE}
     WHERE t >= now64(3, 'UTC') - toIntervalDay({days:UInt16}) AND (mod = 'ips' OR (mod IN ('firewall', 'threats') AND \`in\` != '')) AND match(src, '^[0-9.]+$')
       AND NOT arrayExists(c -> isIPAddressInRange(src, c), ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '198.18.0.0/15', '224.0.0.0/3', '0.0.0.0/8'])
     GROUP BY src ORDER BY last DESC LIMIT 3000`, { days });
  return out.map((r) => ({ src: String(r.src), inn: Number(r.inn), cut: Number(r.cut), ids: Number(r.ids), first: Number(r.first), last: Number(r.last), ports: (r.ports as number[]).map(Number).filter(Boolean), rules: r.rules as string[] }));
}

// Fluxos IPFIX do roteador de borda (tabela gk.flows, gravada pelo gk-ngfw-fluxos).
export type Top = { k: string; bytes: number; n: number };
export type Flow = { ms: number; src: string; sport: number; dst: string; dport: number; proto: string; bytes: number; packets: number; nsrc: string; ndst: string };
export type FlowPoint = { ms: number; bytes: number; n: number };
export type FlowTriple = { src: string; port: string; dst: string; bytes: number; n: number };
export async function netflow(minutes: number, ip: string): Promise<{ last: number; total: Top; src: Top[]; dst: Top[]; ports: Top[]; protos: Top[]; series: FlowPoint[]; triples: FlowTriple[]; flows: Flow[] }> {
  const step = minutes <= 60 ? 2 : minutes <= 1440 ? 30 : 180;
  const p: Record<string, string | number> = { m: minutes, step };
  if (ip) p.ip = ip;
  const where = `t >= now64(3, 'UTC') - toIntervalMinute({m:UInt32})${ip ? " AND (src = {ip:String} OR dst = {ip:String} OR nsrc = {ip:String} OR ndst = {ip:String})" : ""}`;
  const top = (key: string) => rows<Top>(`SELECT ${key} AS k, sum(bytes) AS bytes, count() AS n FROM gk.flows WHERE ${where} GROUP BY k ORDER BY bytes DESC LIMIT 10`, p);
  const [last, total, src, dst, ports, protos, series, triples, flows] = await Promise.all([
    rows<{ ms: number }>(`SELECT toUnixTimestamp64Milli(max(t)) AS ms FROM gk.flows`),
    rows<Top>(`SELECT '' AS k, sum(bytes) AS bytes, count() AS n FROM gk.flows WHERE ${where}`, p),
    top("src"), top("dst"), top("concat(proto, ' ', toString(dport))"),
    rows<Top>(`SELECT proto AS k, sum(bytes) AS bytes, count() AS n FROM gk.flows WHERE ${where} GROUP BY proto ORDER BY bytes DESC LIMIT 6`, p),
    rows<FlowPoint>(`SELECT toUnixTimestamp(toStartOfInterval(t, toIntervalMinute({step:UInt32}))) * 1000 AS ms, sum(bytes) AS bytes, count() AS n FROM gk.flows WHERE ${where} GROUP BY ms ORDER BY ms ASC`, p),
    rows<FlowTriple>(`SELECT src, concat(proto, '/', toString(dport)) AS port, dst, sum(bytes) AS bytes, count() AS n FROM gk.flows WHERE ${where} GROUP BY src, port, dst ORDER BY bytes DESC LIMIT 18`, p),
    rows<Flow>(`SELECT toUnixTimestamp64Milli(t) AS ms, src, sport, dst, dport, proto, bytes, packets, nsrc, ndst FROM gk.flows WHERE ${where} ORDER BY t DESC LIMIT 200`, p),
  ]);
  const num = (x: Top[]) => x.map((r) => ({ k: r.k, bytes: Number(r.bytes), n: Number(r.n) }));
  return {
    last: Number(last[0]?.ms ?? 0),
    total: num(total)[0] ?? { k: "", bytes: 0, n: 0 },
    src: num(src),
    dst: num(dst),
    ports: num(ports),
    protos: num(protos),
    series: series.map((s) => ({ ms: Number(s.ms), bytes: Number(s.bytes), n: Number(s.n) })),
    triples: triples.map((t) => ({ ...t, bytes: Number(t.bytes), n: Number(t.n) })),
    flows: flows.map((f) => ({ ...f, ms: Number(f.ms), bytes: Number(f.bytes), packets: Number(f.packets) })),
  };
}

// Conexões que as regras do painel decidiram (o que CrowdSec, país e reputação barram antes não chega nelas), agrupadas.
export type Seen = { src: string; dst: string; dport: number; proto: string; in: string; out: string; sub: "allowed" | "denied"; n: number; last: number };
export async function decided(days: number): Promise<Seen[]> {
  const out = await rows<Seen>(
    `SELECT src, dst, dport, proto, \`in\`, \`out\`, argMax(sub, t) AS sub, uniq(id) AS n, max(toUnixTimestamp64Milli(t)) AS last FROM ${TABLE}
     WHERE t >= now64(3, 'UTC') - toIntervalDay({days:UInt16}) AND mod = 'firewall' AND (rule = 'default' OR match(rule, '^[0-9]+$')) AND proto IN ('TCP', 'UDP', 'ICMP') AND match(src, '^[0-9.]+$') AND match(dst, '^[0-9.]+$')
     GROUP BY src, dst, dport, proto, \`in\`, \`out\` ORDER BY n DESC LIMIT 20000`, { days });
  return out.map((r) => ({ ...r, dport: Number(r.dport), n: Number(r.n), last: Number(r.last) }));
}

// Caminhos aprendidos (gk.paths, ver fluxos/caminhos.sql).
export type Path = { a: string; b: string; port: number; proto: string; seen: string[]; first: number; last: number; n: number; bytes: number; ex_a: string; ex_b: string };
export async function paths(): Promise<{ since: number; paths: Path[] }> {
  const out = await rows<Path>(
    `SELECT a, b, port, proto, groupUniqArray(seen) AS seen, toUnixTimestamp64Milli(min(first)) AS first, toUnixTimestamp64Milli(max(last)) AS last, sum(n) AS n, sum(bytes) AS bytes, anyLast(ex_a) AS ex_a, anyLast(ex_b) AS ex_b
     FROM gk.paths GROUP BY a, b, port, proto ORDER BY first DESC LIMIT 5000`);
  const list = out.map((r) => ({ ...r, port: Number(r.port), first: Number(r.first), last: Number(r.last), n: Number(r.n), bytes: Number(r.bytes) }));
  const [s] = await rows<{ ms: number }>(`SELECT toUnixTimestamp64Milli(min(first)) AS ms FROM gk.paths WHERE seen = 'borda'`);
  return { since: Number(s?.ms ?? 0), paths: list };
}
