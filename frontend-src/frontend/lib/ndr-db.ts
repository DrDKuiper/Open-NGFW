import { promises as fs } from "fs";
import { Intel, enrich } from "@/lib/intel-server";

// Motor NDR comportamental (100% passivo) sobre o ClickHouse (gk.events e gk.flows).
const URL_ = process.env.GK_CLICKHOUSE_URL || "http://127.0.0.1:8123";
let key: string | null = null;

const PRIV_SRC = "match(src, '^(10\\\\.|192\\\\.168\\\\.|172\\\\.(1[6-9]|2\\\\d|3[01])\\\\.)')";
const PUB_DST = "match(dst, '^[0-9.]+$') AND NOT arrayExists(c -> isIPAddressInRange(dst, c), ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3', '0.0.0.0/8'])";
const PRIV_DST = "match(dst, '^(10\\\\.|192\\\\.168\\\\.|172\\\\.(1[6-9]|2\\\\d|3[01])\\\\.)')";

async function ch<T>(query: string, params: Record<string, string | number> = {}): Promise<T[]> {
  key ??= (await fs.readFile(process.env.GK_CLICKHOUSE_KEY_FILE || "/etc/gk-ngfw-logs/read.key", "utf8")).trim();
  const qs = new URLSearchParams(Object.entries(params).map(([k, v]) => [`param_${k}`, String(v).replace(/\\/g, "\\\\").replace(/\t/g, "\\t").replace(/\n/g, "\\n")]));
  const r = await fetch(`${URL_}/?${qs}`, {
    method: "POST",
    body: `${query} FORMAT JSONEachRow`,
    cache: "no-store",
    headers: { "X-ClickHouse-User": "gk_read", "X-ClickHouse-Key": key },
    signal: AbortSignal.timeout(20_000),
  });
  const text = await r.text();
  if (!r.ok) {
    if (r.status === 401 || r.status === 403) key = null;
    throw new Error(text.slice(0, 200));
  }
  return text.split("\n").filter(Boolean).map((l) => JSON.parse(l) as T);
}

export type BeaconRow = { src: string; dst: string; dport: number; count: number; avg_sec: number; cv: number; span_sec: number; last: number; dst_org?: string | null; dst_cc?: string | null };
export type ExfilRow = { src: string; recent_bytes: number; baseline_bytes: number; ratio: number; source: "flows" | "events" };
export type ScanRow = { src: string; dst_count: number; denied_ports: number; total_events: number; last: number };
export type SignalRow = { src: string; ips_crit: number; ips_high: number; virus: number; threats: number; last: number };
export type RiskHost = {
  ip: string; score: number; level: "critical" | "high" | "medium" | "low";
  beacons: number; exfil: number; scans: number; ips_crit: number; ips_high: number; virus: number; threats: number;
  last: number; reasons: string[]; intel: Intel | null;
};

export async function beaconing(hours: number): Promise<BeaconRow[]> {
  const rows = await ch<{ src: string; dst: string; dport: number; cnt: number; avg_sec: number; sd: number; span_sec: number; last: number }>(
    `SELECT src, dst, dport, count() AS cnt,
            arrayAvg(diffs) AS avg_sec,
            stddevPop(diffs) AS sd,
            max(ts) - min(ts) AS span_sec,
            max(toUnixTimestamp64Milli(t)) AS last
     FROM (
       SELECT src, dst, dport, t, toUnixTimestamp(t) AS ts,
              arrayFilter(x -> x > 0, arrayDifference(arraySort(groupArray(toUnixTimestamp(t))))) AS diffs
       FROM gk.events
       WHERE t >= now64(3, 'UTC') - toIntervalHour({h:UInt16})
         AND mod IN ('firewall', 'web') AND ${PRIV_SRC} AND ${PUB_DST}
       GROUP BY src, dst, dport
       HAVING count() >= 12
     )
     WHERE length(diffs) >= 8 AND avg_sec >= 10 AND span_sec >= 1800 AND (sd / avg_sec) < 0.22
     ORDER BY (sd / avg_sec) ASC, cnt DESC
     LIMIT 50`,
    { h: hours },
  ).catch(() =>
    // Compatibilidade caso a versão do ClickHouse não permita aggregate dentro de subquery com t
    ch<{ src: string; dst: string; dport: number; cnt: number; avg_sec: number; sd: number; span_sec: number; last: number }>(
      `WITH arrayFilter(x -> x > 0, arrayDifference(arraySort(groupArray(toUnixTimestamp(t))))) AS diffs
       SELECT src, dst, dport, count() AS cnt,
              arrayAvg(diffs) AS avg_sec,
              sqrt(arrayAvg(arrayMap(x -> pow(x - arrayAvg(diffs), 2), diffs))) AS sd,
              max(toUnixTimestamp(t)) - min(toUnixTimestamp(t)) AS span_sec,
              max(toUnixTimestamp64Milli(t)) AS last
       FROM gk.events
       WHERE t >= now64(3, 'UTC') - toIntervalHour({h:UInt16})
         AND mod IN ('firewall', 'web') AND ${PRIV_SRC} AND ${PUB_DST}
       GROUP BY src, dst, dport
       HAVING count() >= 12 AND length(diffs) >= 8 AND avg_sec >= 10 AND span_sec >= 1800 AND (sd / avg_sec) < 0.22
       ORDER BY (sd / avg_sec) ASC, cnt DESC
       LIMIT 50`,
      { h: hours },
    ),
  );
  return rows.map((r) => ({
    src: r.src, dst: r.dst, dport: Number(r.dport), count: Number(r.cnt),
    avg_sec: Math.round(Number(r.avg_sec)), cv: Number(r.avg_sec) > 0 ? Number((Number(r.sd) / Number(r.avg_sec)).toFixed(3)) : 0,
    span_sec: Number(r.span_sec), last: Number(r.last),
  }));
}

async function exfilFrom(table: "gk.flows" | "gk.events", hours: number): Promise<ExfilRow[]> {
  const extraWhere = table === "gk.events" ? "AND mod = 'web'" : "";
  const windows = Math.max(1, (7 * 24) / hours);
  const rows = await ch<{ src: string; recent_b: string | number; hist_b: string | number }>(
    `SELECT src,
            sumIf(bytes, t >= now64(3, 'UTC') - toIntervalHour({h:UInt16})) AS recent_b,
            sumIf(bytes, t < now64(3, 'UTC') - toIntervalHour({h:UInt16})) / {w:Float64} AS hist_b
     FROM ${table}
     WHERE t >= now64(3, 'UTC') - toIntervalDay(7)
       AND ${PRIV_SRC} AND ${PUB_DST} ${extraWhere}
     GROUP BY src
     HAVING recent_b >= 50000000
     ORDER BY recent_b DESC
     LIMIT 30`,
    { h: hours, w: windows },
  );
  const out: ExfilRow[] = [];
  for (const r of rows) {
    const rec = Number(r.recent_b);
    const base = Number(r.hist_b);
    const ratio = base > 1_000_000 ? rec / base : rec / 10_000_000;
    if (ratio >= 3.0) {
      out.push({
        src: r.src, recent_bytes: rec, baseline_bytes: Math.round(base),
        ratio: Number(ratio.toFixed(1)), source: table === "gk.flows" ? "flows" : "events",
      });
    }
  }
  return out.sort((a, b) => b.ratio - a.ratio);
}

export async function exfiltration(hours: number): Promise<ExfilRow[]> {
  try {
    const f = await exfilFrom("gk.flows", hours);
    if (f.length > 0) return f;
  } catch { /* gk.flows pode não estar instalado */ }
  return exfilFrom("gk.events", hours).catch(() => []);
}

export async function lateralScans(hours: number): Promise<ScanRow[]> {
  const rows = await ch<{ src: string; dst_count: number; denied_ports: number; total_events: number; last: number }>(
    `SELECT src,
            uniqExactIf(dst, ${PRIV_DST} AND dst != src) AS dst_count,
            uniqExactIf(dport, sub = 'denied' AND dport > 0) AS denied_ports,
            count() AS total_events,
            max(toUnixTimestamp64Milli(t)) AS last
     FROM gk.events
     WHERE t >= now64(3, 'UTC') - toIntervalHour({h:UInt16})
       AND mod = 'firewall' AND ${PRIV_SRC}
     GROUP BY src
     HAVING dst_count >= 15 OR denied_ports >= 20
     ORDER BY denied_ports DESC, dst_count DESC
     LIMIT 30`,
    { h: hours },
  );
  return rows.map((r) => ({
    src: r.src, dst_count: Number(r.dst_count), denied_ports: Number(r.denied_ports),
    total_events: Number(r.total_events), last: Number(r.last),
  }));
}

export async function hostSignals(hours: number): Promise<SignalRow[]> {
  const rows = await ch<{ src: string; ips_crit: number; ips_high: number; virus: number; threats: number; last: number }>(
    `SELECT src,
            uniqExactIf(id, mod = 'ips' AND severity = 'Critical') AS ips_crit,
            uniqExactIf(id, mod = 'ips' AND severity = 'High') AS ips_high,
            uniqExactIf(id, mod = 'threats' AND startsWith(rule, 'virus_')) AS virus,
            uniqExactIf(id, mod = 'threats' AND sub = 'denied') AS threats,
            max(toUnixTimestamp64Milli(t)) AS last
     FROM gk.events
     WHERE t >= now64(3, 'UTC') - toIntervalHour({h:UInt16})
       AND ${PRIV_SRC}
       AND mod IN ('ips', 'threats')
     GROUP BY src
     HAVING ips_crit > 0 OR ips_high > 0 OR virus > 0 OR threats > 0
     ORDER BY ips_crit DESC, virus DESC, ips_high DESC, threats DESC
     LIMIT 100`,
    { h: hours },
  );
  return rows.map((r) => ({
    src: r.src, ips_crit: Number(r.ips_crit), ips_high: Number(r.ips_high),
    virus: Number(r.virus), threats: Number(r.threats), last: Number(r.last),
  }));
}

export async function ndrReport(hours: number, locale?: string) {
  const h = [6, 24, 72].includes(hours) ? hours : 24;
  const [beacons, exfil, scans, signals] = await Promise.all([
    beaconing(h).catch(() => [] as BeaconRow[]),
    exfiltration(h).catch(() => [] as ExfilRow[]),
    lateralScans(h).catch(() => [] as ScanRow[]),
    hostSignals(h),
  ]);

  const map = new Map<string, RiskHost>();
  const ensure = (ip: string): RiskHost => {
    let x = map.get(ip);
    if (!x) {
      x = { ip, score: 0, level: "low", beacons: 0, exfil: 0, scans: 0, ips_crit: 0, ips_high: 0, virus: 0, threats: 0, last: 0, reasons: [], intel: null };
      map.set(ip, x);
    }
    return x;
  };
  for (const b of beacons) { const x = ensure(b.src); x.beacons++; x.last = Math.max(x.last, b.last); }
  for (const e of exfil) { const x = ensure(e.src); x.exfil++; }
  for (const s of scans) { const x = ensure(s.src); x.scans++; x.last = Math.max(x.last, s.last); }
  for (const g of signals) {
    const x = ensure(g.src);
    x.ips_crit += g.ips_crit; x.ips_high += g.ips_high; x.virus += g.virus; x.threats += g.threats;
    x.last = Math.max(x.last, g.last);
  }

  const list = Array.from(map.values());
  for (const x of list) {
    let score = 0;
    const reasons: string[] = [];
    if (x.virus > 0) { score += Math.min(60, x.virus * 45); reasons.push(`Malware (${x.virus})`); }
    if (x.ips_crit > 0) { score += Math.min(60, x.ips_crit * 35); reasons.push(`IPS crítico (${x.ips_crit})`); }
    if (x.ips_high > 0) { score += Math.min(40, x.ips_high * 15); reasons.push(`IPS alto (${x.ips_high})`); }
    if (x.beacons > 0) { score += Math.min(45, x.beacons * 25); reasons.push(`Beaconing C2 (${x.beacons})`); }
    if (x.exfil > 0) { score += 35; reasons.push("Pico de upload"); }
    if (x.scans > 0) { score += 30; reasons.push("Varredura interna"); }
    if (x.threats > 0) { score += Math.min(20, Math.ceil(x.threats / 2) * 5); reasons.push(`Ameaças barradas (${x.threats})`); }
    x.score = Math.min(100, score);
    x.level = x.score >= 80 ? "critical" : x.score >= 55 ? "high" : x.score >= 25 ? "medium" : "low";
    x.reasons = reasons;
  }

  const hosts = Array.from(map.values()).sort((a, b) => b.score - a.score || b.last - a.last).slice(0, 100);
  const allIps = Array.from(new Set([...hosts.map((x) => x.ip), ...beacons.map((b) => b.dst)]));
  const info = await enrich(allIps, { locale, rdns: false }).catch(() => ({} as Record<string, Intel>));
  for (const x of hosts) x.intel = info[x.ip] ?? null;
  for (const b of beacons) { b.dst_org = info[b.dst]?.org ?? null; b.dst_cc = info[b.dst]?.cc ?? null; }

  return {
    available: true,
    hours: h,
    summary: {
      hosts_at_risk: hosts.filter((x) => x.score >= 25).length,
      critical: hosts.filter((x) => x.level === "critical").length,
      beacons: beacons.length,
      exfil: exfil.length,
      scans: scans.length,
    },
    hosts,
    beacons,
    exfil,
    scans,
  };
}
