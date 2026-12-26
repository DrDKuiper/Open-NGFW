import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Alertas do Suricata lidos do fast.log, que só tem alertas. O backend lê os últimos 4 MB do eve.json, que nesta rede
// são poucos instantes (quase tudo é mDNS e fluxo), e por isso perdia a maior parte dos alertas.
const LOG = process.env.GK_FAST_LOG || "/var/log/suricata/fast.log";
const MAX = 20_000_000;
const LINE = /^(\d\d)\/(\d\d)\/(\d{4})-(\d\d):(\d\d):(\d\d)\.(\d{3})\d*\s+(.*?)\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\] (?:\[Classification: (.*?)\] )?\[Priority: (\d+)\](?: \{(\S+)\} (\S+) -> (\S+))?/;
const SEV: Record<string, string> = { "1": "critical", "2": "high", "3": "medium" };
const host = (e?: string) => {
  if (!e) return "-";
  const m6 = /^\[([0-9a-fA-F:]+)\]:\d+$/.exec(e);
  if (m6) return m6[1];
  const m4 = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(e);
  if (m4) return m4[1];
  return e;
};

async function readTail(file: string, max: number): Promise<{ text: string; key: string }> {
  const f = await fs.open(file, "r");
  try {
    const st = await f.stat();
    const len = Math.min(st.size, max);
    const buf = Buffer.alloc(len);
    await f.read(buf, 0, len, st.size - len);
    return { text: buf.toString("utf8"), key: `${st.ino}:${st.size}:${st.mtimeMs}` };
  } finally { await f.close(); }
}

type Alert = { timestamp: string; source: string; threat_type: string; threat_name: string; signature_id: number; severity: string; src_ip: string; dst_ip: string; proto: string; action_taken: string };
let cache: { key: string; rows: Alert[]; partial: boolean } | null = null;

async function load() {
  const f = await fs.open(LOG, "r");
  try {
    const st = await f.stat();
    const wantOlder = st.size < MAX / 4;
    const olderSt = wantOlder ? await fs.stat(`${LOG}.1`).catch(() => null) : null;
    const key = `${st.ino}:${st.size}:${st.mtimeMs}|${olderSt ? `${olderSt.ino}:${olderSt.size}:${olderSt.mtimeMs}` : ""}`;
    if (cache?.key === key) return cache;
    const len = Math.min(st.size, MAX);
    const buf = Buffer.alloc(len);
    await f.read(buf, 0, len, st.size - len);
    const rows: Alert[] = [];
    // logo depois da rotação, as 24 h continuam no arquivo anterior (lê apenas o final para evitar OOM)
    const older = olderSt ? (await readTail(`${LOG}.1`, MAX).catch(() => ({ text: "" }))).text : "";
    for (const l of (older + "\n" + buf.toString("utf8")).split("\n")) {
      const m = LINE.exec(l);
      if (!m) continue;
      rows.push({
        timestamp: new Date(+m[3], +m[1] - 1, +m[2], +m[4], +m[5], +m[6], +m[7]).toISOString(), source: "suricata", threat_type: m[11] || "IDS Alert", threat_name: m[10], signature_id: Number(m[9]),
        severity: SEV[m[12]] ?? "low", src_ip: host(m[14]), dst_ip: host(m[15]), proto: m[13] ?? "-", action_taken: /drop/i.test(m[8]) ? "blocked" : "allowed",
      });
    }
    return (cache = { key, rows: rows.reverse(), partial: st.size > len });
  } finally { await f.close(); }
}

const decoder = (a: Alert) => a.threat_name.startsWith("SURICATA ") && a.signature_id >= 2200000 && a.signature_id < 2300000;

export async function GET(req: NextRequest) {
  const limit = Math.min(2000, Math.max(1, Number(req.nextUrl.searchParams.get("limit")) || 500));
  try {
    const { rows } = await load();
    const since = Date.now() - 86400_000;
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    const groups = new Map<number, { alert: Alert; n: number }>();
    for (const a of rows) {
      if (Date.parse(a.timestamp) < since) continue;
      if (decoder(a)) continue;
      counts[a.severity]++;
      const g = groups.get(a.signature_id);
      if (g) g.n++; else groups.set(a.signature_id, { alert: a, n: 1 });
    }
    const top = Array.from(groups.values()).sort((a, b) => b.n - a.n).slice(0, 50);
    return NextResponse.json({ available: true, alerts: (req.nextUrl.searchParams.has("decoder") ? rows : rows.filter((r) => !decoder(r))).slice(0, limit), day: { counts, groups: top } }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "alert log unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
}
