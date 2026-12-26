import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";
import { AppRisk, classifyHost, extractHost } from "@/lib/appid";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const URL_ = process.env.GK_CLICKHOUSE_URL || "http://127.0.0.1:8123";
let key: string | null = null;

async function ch<T>(query: string, params: Record<string, string | number>): Promise<T[]> {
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
  if (!r.ok) { if (r.status === 401 || r.status === 403) key = null; throw new Error(text.slice(0, 200)); }
  return text.split("\n").filter(Boolean).map((l) => JSON.parse(l) as T);
}

type RawDom = { host: string; cnt: string | number; bytes: string | number; users: string[] };
type AppAgg = { app: string; category: string; risk: AppRisk; hits: number; bytes: number; hosts: Set<string>; domains: Set<string> };

export async function GET(req: NextRequest) {
  const rawH = Number(req.nextUrl.searchParams.get("hours")) || 24;
  const hours = [6, 24, 72].includes(rawH) ? rawH : 24;
  try {
    const rows = await ch<RawDom>(
      `SELECT domainWithoutWWW(lower(extract(text, '^(?:[a-z]+://)?([^/:?# ]+)'))) AS host,
              count() AS cnt,
              sum(bytes) AS bytes,
              groupUniqArray(25)(src) AS users
       FROM gk.events
       WHERE t >= now64(3, 'UTC') - toIntervalHour({h:UInt16})
         AND mod = 'web' AND text != ''
       GROUP BY host
       HAVING host != ''
       ORDER BY cnt DESC
       LIMIT 1000`,
      { h: hours },
    );

    const byApp = new Map<string, AppAgg>();
    const byCat = new Map<string, { category: string; hits: number; bytes: number; apps: Set<string> }>();
    const dohHosts = new Set<string>();

    for (const r of rows) {
      const host = extractHost(String(r.host ?? ""));
      if (!host) continue;
      const cls = classifyHost(host);
      const cnt = Number(r.cnt) || 0;
      const bytes = Number(r.bytes) || 0;
      const users = Array.isArray(r.users) ? r.users : [];
      if (cls.category === "DNS cifrado / Evasão") users.forEach((u) => dohHosts.add(u));

      const keyApp = cls.category === "Web geral" ? "Web geral (não classificado)" : cls.app;
      let a = byApp.get(keyApp);
      if (!a) {
        a = { app: keyApp, category: cls.category, risk: cls.risk, hits: 0, bytes: 0, hosts: new Set(), domains: new Set() };
        byApp.set(keyApp, a);
      }
      a.hits += cnt;
      a.bytes += bytes;
      users.forEach((u) => a!.hosts.add(u));
      if (a.domains.size < 5) a.domains.add(host);

      let c = byCat.get(cls.category);
      if (!c) { c = { category: cls.category, hits: 0, bytes: 0, apps: new Set() }; byCat.set(cls.category, c); }
      c.hits += cnt; c.bytes += bytes; c.apps.add(keyApp);
    }

    const apps = Array.from(byApp.values())
      .map((a) => ({ app: a.app, category: a.category, risk: a.risk, hits: a.hits, bytes: a.bytes, hosts: a.hosts.size, sample_hosts: Array.from(a.hosts).slice(0, 6), domains: Array.from(a.domains) }))
      .sort((x, y) => (x.category === "Web geral" ? 1 : 0) - (y.category === "Web geral" ? 1 : 0) || y.hits - x.hits)
      .slice(0, 80);

    const categories = Array.from(byCat.values())
      .map((c) => ({ category: c.category, hits: c.hits, bytes: c.bytes, app_count: c.apps.size }))
      .sort((a, b) => b.hits - a.hits);

    return NextResponse.json({
      available: true,
      hours,
      apps,
      categories,
      doh_hosts: Array.from(dohHosts).sort(),
    }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ available: false, hours, apps: [], categories: [], doh_hosts: [] }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
}
