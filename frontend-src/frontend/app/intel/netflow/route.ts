import { NextRequest, NextResponse } from "next/server";
import { isIp, netflow } from "@/lib/logs-db";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  const m = Math.min(43200, Math.max(1, Math.round(Number(q.get("minutes"))) || 60));
  const ip = (q.get("ip") ?? "").trim();
  try { return NextResponse.json(await netflow(m, isIp(ip) ? ip : ""), { headers: { "Cache-Control": "no-store" } }); }
  catch { return NextResponse.json({ error: "flow database unavailable" }, { status: 503 }); }
}
