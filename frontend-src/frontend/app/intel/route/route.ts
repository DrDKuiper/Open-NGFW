import { NextRequest, NextResponse } from "next/server";
import { execFile } from "child_process";
import { isIPv4 } from "net";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const ip = (args: string[]) => new Promise<unknown[]>((ok) => execFile("/usr/sbin/ip", ["-j", ...args], { timeout: 4000 }, (e, o) => { try { ok(e ? [] : JSON.parse(String(o) || "[]")); } catch { ok([]); } }));
// Tabela de rotas do kernel e, com ?to=, o caminho que um destino tomaria. Só consulta.
export async function GET(req: NextRequest) {
  const to = req.nextUrl.searchParams.get("to");
  if (to !== null) {
    if (!isIPv4(to)) return NextResponse.json({ error: "invalid address" }, { status: 400 });
    const [r] = (await ip(["route", "get", to])) as { gateway?: string; dev?: string; prefsrc?: string }[];
    return NextResponse.json({ found: !!r, gateway: r?.gateway ?? null, dev: r?.dev ?? null, source: r?.prefsrc ?? null }, { headers: { "Cache-Control": "no-store" } });
  }
  const rows = (await ip(["-4", "route", "show"])) as { dst: string; gateway?: string; dev?: string; metric?: number; protocol?: string; nexthops?: { gateway: string; dev: string; weight: number }[] }[];
  return NextResponse.json(rows.map((r) => ({ dst: r.dst, via: r.gateway ?? r.nexthops?.map((n) => n.gateway).join(" + ") ?? null, dev: r.dev ?? r.nexthops?.map((n) => n.dev).join(" + ") ?? "", metric: r.metric ?? 0, origin: r.protocol === "201" ? "gatekeeper" : r.protocol === "kernel" ? "connected" : "interface" })), { headers: { "Cache-Control": "no-store" } });
}
