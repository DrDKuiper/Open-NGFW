import { NextResponse } from "next/server";
import { execFile } from "child_process";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Tabela de vizinhos do kernel (ARP e NDP). Só leitura; não envia nada à rede.
type Neigh = { dst?: string; dev?: string; lladdr?: string; state?: string[]; router?: unknown };

export async function GET() {
  const out = await new Promise<string | null>((ok) => execFile("/usr/sbin/ip", ["-j", "neigh", "show"], { timeout: 5000, maxBuffer: 8_000_000 }, (e, o) => ok(e ? null : String(o))));
  if (out === null) return NextResponse.json({ available: false, rows: [] }, { headers: { "Cache-Control": "no-store" } });
  let parsed: Neigh[] = [];
  try { parsed = JSON.parse(out || "[]") as Neigh[]; } catch { return NextResponse.json({ available: false, rows: [] }, { headers: { "Cache-Control": "no-store" } }); }
  const rows = parsed.filter((n) => n.dst && n.dev).map((n) => ({ ip: n.dst, dev: n.dev, mac: n.lladdr ?? null, state: n.state?.[0] ?? "", router: "router" in n }));
  return NextResponse.json({ available: true, rows }, { headers: { "Cache-Control": "no-store" } });
}
