import { NextRequest, NextResponse } from "next/server";
import { history } from "@/lib/logs-db";
import { span } from "@/lib/logs-query";
import type { Filt } from "@/lib/logs";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Página de registros mais antigos que ?before=<ms>. Os filtros (?f=[{col,op,value}]) valem no banco inteiro, não só no que está na tela.
const PAGE = 500;
export async function GET(req: NextRequest) {
  const p = req.nextUrl.searchParams; let filters: Filt[] = [];
  try { const f = JSON.parse(p.get("f") ?? "[]"); if (Array.isArray(f)) filters = f.filter((x) => x && typeof x.col === "string" && typeof x.value === "string" && x.value.length <= 200); } catch { return NextResponse.json({ error: "invalid filter" }, { status: 400 }); }
  try {
    const rows = await history({ ...span(p), before: Math.max(0, Number(p.get("before")) || 0), filters }, PAGE);
    return NextResponse.json({ rows, more: rows.length === PAGE }, { headers: { "Cache-Control": "no-store" } });
  } catch (e) { console.error("histórico de logs:", e instanceof Error ? e.message : e); return NextResponse.json({ error: "log database unavailable" }, { status: 503 }); }
}
