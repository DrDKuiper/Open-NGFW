import { NextRequest, NextResponse } from "next/server";
import { SERVICES } from "@/lib/services";
import { local } from "@/lib/log-parse";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Conexões abertas (conntrack, via backend) sem as do servidor com ele mesmo (127.0.0.1, ::1): só o tráfego da rede.
// ?search= ?proto= ?limit= valem para a lista; aplicações e hosts são contados sobre todas as conexões.
type Conn = { protocol: string; src_ip: string; src_port: number | null; dst_ip: string; dst_port: number | null; bytes: number };
const PORTS = new Map<string, string>();
for (const s of SERVICES) for (const p of s.ports.split(",")) if (/^\d+$/.test(p) && !PORTS.has(`${s.proto}/${p}`)) PORTS.set(`${s.proto}/${p}`, s.name);
PORTS.set("TCP/8091", "Painel do gateway");

export async function GET(req: NextRequest) {
  const p = req.nextUrl.searchParams; const q = (p.get("search") ?? "").trim().toLowerCase(), proto = (p.get("proto") ?? "").toUpperCase();
  const limit = Math.min(1000, Math.max(1, Number(p.get("limit")) || 300));
  let d: { available: boolean; entries: Conn[]; note: string | null };
  try {
    const r = await fetch(`${process.env.OPEN_NGFW_BACKEND_URL || "http://127.0.0.1:3000"}/api/firewall/states?limit=50000`, { cache: "no-store", headers: { Authorization: `Bearer ${process.env.OPEN_NGFW_API_TOKEN}` }, signal: AbortSignal.timeout(15_000) });
    if (!r.ok) throw new Error(String(r.status)); d = await r.json();
  } catch { return NextResponse.json({ error: "backend unavailable" }, { status: 502 }); }
  const all = d.entries.filter((c) => !local(c.src_ip) && !local(c.dst_ip));
  const count = (key: (c: Conn) => string) => { const m = new Map<string, { n: number; bytes: number }>(); for (const c of all) { const k = key(c); const x = m.get(k) ?? { n: 0, bytes: 0 }; x.n++; x.bytes += c.bytes; m.set(k, x); } return Array.from(m.entries()).map(([name, v]) => ({ name, ...v })).sort((a, b) => b.n - a.n); };
  const hit = all.filter((c) => (!proto || c.protocol.toUpperCase().startsWith(proto)) && (!q || [c.src_ip, c.dst_ip, c.src_port, c.dst_port].some((v) => v != null && String(v).includes(q))));
  return NextResponse.json({
    available: d.available, note: d.note, total_count: all.length, matching: hit.length, returned_count: Math.min(limit, hit.length), entries: hit.slice(0, limit),
    apps: count((c) => (/^ICMP/i.test(c.protocol) ? "ICMP" : PORTS.get(`${c.protocol.toUpperCase()}/${c.dst_port}`) ?? (c.dst_port ? `${c.protocol.toUpperCase()} ${c.dst_port}` : c.protocol.toUpperCase()))).slice(0, 10),
    hosts: count((c) => c.src_ip).slice(0, 10),
  }, { headers: { "Cache-Control": "no-store" } });
}
