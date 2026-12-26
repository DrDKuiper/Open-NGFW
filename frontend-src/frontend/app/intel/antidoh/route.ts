import { NextRequest, NextResponse } from "next/server";
import { readSettings, readStateFile, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type Cfg = { enabled: boolean; block_doh: boolean; block_dot: boolean; block_quic: boolean; extra_ips: string[]; except_ips: string[] };
const DEFAULTS: Cfg = { enabled: false, block_doh: true, block_dot: true, block_quic: false, extra_ips: [], except_ips: [] };
const list = (v: unknown) => Array.from(new Set((Array.isArray(v) ? v : []).map((x) => String(x ?? "").trim()).filter((x) => /^[0-9a-fA-F:./]{3,43}$/.test(x)))).slice(0, 200);

export async function GET() {
  const [cfg, state] = await Promise.all([
    readSettings<Partial<Cfg>>("antidoh", {}),
    readStateFile<Record<string, unknown> | null>("antidoh", null),
  ]);
  return NextResponse.json({ settings: { ...DEFAULTS, ...cfg }, state }, { headers: { "Cache-Control": "no-store" } });
}

export async function PUT(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!b || typeof b !== "object") return NextResponse.json({ error: "bad request" }, { status: 400 });
  const next: Cfg = {
    enabled: b.enabled === true,
    block_doh: b.block_doh !== false,
    block_dot: b.block_dot !== false,
    block_quic: b.block_quic === true,
    extra_ips: list(b.extra_ips),
    except_ips: list(b.except_ips),
  };
  try {
    await withSettingsLock("antidoh", () => writeSettings("antidoh", next));
  } catch {
    return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 });
  }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `antidoh enabled=${next.enabled}` });
  return NextResponse.json(next);
}
