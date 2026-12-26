import { NextRequest, NextResponse } from "next/server";
import { readSettings, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type SlaCfg = { enabled: boolean; max_rtt_ms: number; max_jitter_ms: number; max_loss_pct: number };
const DEFAULTS: SlaCfg = { enabled: false, max_rtt_ms: 150, max_jitter_ms: 40, max_loss_pct: 10 };

export async function GET() {
  const cfg = await readSettings<Partial<SlaCfg>>("sdwan", {});
  return NextResponse.json({ ...DEFAULTS, ...cfg }, { headers: { "Cache-Control": "no-store" } });
}

export async function PUT(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!b || typeof b !== "object") return NextResponse.json({ error: "bad request" }, { status: 400 });
  const next: SlaCfg = {
    enabled: b.enabled === true,
    max_rtt_ms: Math.min(2000, Math.max(10, Math.round(Number(b.max_rtt_ms)) || 150)),
    max_jitter_ms: Math.min(1000, Math.max(5, Math.round(Number(b.max_jitter_ms)) || 40)),
    max_loss_pct: Math.min(50, Math.max(1, Math.round(Number(b.max_loss_pct)) || 10)),
  };
  try {
    await withSettingsLock("sdwan", () => writeSettings("sdwan", next));
  } catch {
    return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 });
  }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `sdwan-sla enabled=${next.enabled}` });
  return NextResponse.json(next);
}
