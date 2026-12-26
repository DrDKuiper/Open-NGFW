import { NextRequest, NextResponse } from "next/server";
import { decided } from "@/lib/logs-db";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET(req: NextRequest) {
  const days = Math.min(90, Math.max(1, Math.round(Number(req.nextUrl.searchParams.get("days"))) || 7));
  try { return NextResponse.json(await decided(days), { headers: { "Cache-Control": "no-store" } }); }
  catch { return NextResponse.json({ error: "log database unavailable" }, { status: 503 }); }
}
