import { NextResponse } from "next/server";
import { paths } from "@/lib/logs-db";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET() {
  try { return NextResponse.json(await paths(), { headers: { "Cache-Control": "no-store" } }); }
  catch { return NextResponse.json({ error: "log database unavailable" }, { status: 503 }); }
}
