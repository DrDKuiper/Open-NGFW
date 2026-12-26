import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Soma os dias consolidados pelo gk-ngfw-report. ?from=AAAA-MM-DD&to=AAAA-MM-DD, opcional ?host=IP.
const DIR = process.env.GK_REPORT_DIR || "/var/lib/gk-ngfw-reports";
const DAY = /^\d{4}-\d\d-\d\d$/;
type Host = { c: number; d: number; w: number; b: number; x: number };
type Day = { hosts: Record<string, Host>; sites: Record<string, number>; blocked: Record<string, number>; dst: Record<string, number>; ports: Record<string, number>; rules: Record<string, number>; threats: Record<string, number>; ips: Record<string, { name: string; sev: number; n: number }>; hours: number[][]; virus: [number, string, string, string][]; auth: { ok: number; fail: number } };
const top = (m: Record<string, number>, n: number) => Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, n);

export async function GET(req: NextRequest) {
  const p = req.nextUrl.searchParams; const from = p.get("from") ?? "", to = p.get("to") ?? "";
  if (!DAY.test(from) || !DAY.test(to) || from > to) return NextResponse.json({ error: "invalid period" }, { status: 400 });
  let names: string[] = [];
  try { names = (await fs.readdir(DIR)).filter((f) => /^\d{4}-\d\d-\d\d\.json$/.test(f)).sort(); } catch { return NextResponse.json({ error: "report collector not installed" }, { status: 503 }); }
  const sum = {
    sites: Object.create(null),
    blocked: Object.create(null),
    dst: Object.create(null),
    ports: Object.create(null),
    rules: Object.create(null),
    threats: Object.create(null),
  } as Record<"sites" | "blocked" | "dst" | "ports" | "rules" | "threats", Record<string, number>>;
  const hosts: Record<string, Host> = Object.create(null);
  const ips: Day["ips"] = Object.create(null);
  const virus: Day["virus"] = []; const auth = { ok: 0, fail: 0 };
  const hours = Array.from({ length: 24 }, () => [0, 0, 0, 0]); const days: { day: string; allowed: number; denied: number; web: number; bytes: number }[] = [];
  for (const f of names.filter((n) => n.slice(0, 10) >= from && n.slice(0, 10) <= to)) {
    let d: Day; try { d = JSON.parse(await fs.readFile(`${DIR}/${f}`, "utf8")); } catch { continue; }
    for (const k of Object.keys(sum) as (keyof typeof sum)[]) for (const [a, n] of Object.entries(d[k])) sum[k][a] = (sum[k][a] ?? 0) + n;
    for (const [ip, h] of Object.entries(d.hosts)) { const x = (hosts[ip] ??= { c: 0, d: 0, w: 0, b: 0, x: 0 }); x.c += h.c; x.d += h.d; x.w += h.w; x.b += h.b; x.x += h.x; }
    for (const [s, v] of Object.entries(d.ips)) { const x = (ips[s] ??= { ...v, n: 0 }); x.n += v.n; }
    virus.push(...d.virus); auth.ok += d.auth.ok; auth.fail += d.auth.fail;
    const t = [0, 0, 0, 0]; d.hours.forEach((h, i) => h.forEach((n, j) => { hours[i][j] += n; t[j] += n; }));
    days.push({ day: f.slice(0, 10), allowed: t[0], denied: t[1], web: t[2], bytes: t[3] });
  }
  return NextResponse.json({
    first: names[0]?.slice(0, 10) ?? null, days, hours: hours.map(([allowed, denied, web, bytes], hour) => ({ hour, allowed, denied, web, bytes })),
    totals: { hosts: Object.values(hosts).filter((h) => h.c + h.w > 0).length, sites: Object.keys(sum.sites).length, allowed: days.reduce((a, d) => a + d.allowed, 0), denied: days.reduce((a, d) => a + d.denied, 0), web: days.reduce((a, d) => a + d.web, 0), bytes: days.reduce((a, d) => a + d.bytes, 0), blocked: Object.values(sum.blocked).reduce((a, b) => a + b, 0), virus: virus.length },
    hosts: Object.entries(hosts).sort((a, b) => b[1].b + b[1].c + b[1].w - (a[1].b + a[1].c + a[1].w)).slice(0, 200).map(([ip, h]) => ({ ip, ...h })),
    sites: top(sum.sites, 200), blocked: top(sum.blocked, 200), dst: top(sum.dst, 300), ports: top(sum.ports, 50), rules: top(sum.rules, 50), threats: top(sum.threats, 50),
    ips: Object.entries(ips).sort((a, b) => a[1].sev - b[1].sev || b[1].n - a[1].n).slice(0, 100).map(([sid, v]) => ({ sid, ...v })), virus: virus.sort((a, b) => b[0] - a[0]).slice(0, 200), auth,
  }, { headers: { "Cache-Control": "no-store" } });
}
