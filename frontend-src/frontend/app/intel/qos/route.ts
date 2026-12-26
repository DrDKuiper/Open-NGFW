import { NextRequest, NextResponse } from "next/server";
import { readSettings, readStateFile, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type QosRule = { iface: string; bandwidth_mbps: number; overhead: "ethernet" | "pppoe-ptm" | "none"; diffserv: "diffserv4" | "besteffort"; nat: boolean };
type QosCfg = { enabled: boolean; mode: "cake" | "fq_codel"; rules: QosRule[] };
const DEFAULTS: QosCfg = { enabled: false, mode: "cake", rules: [] };

export async function GET() {
  const [cfg, state] = await Promise.all([
    readSettings<Partial<QosCfg>>("qos", {}),
    readStateFile<Record<string, unknown> | null>("qos", null),
  ]);
  return NextResponse.json({ settings: { ...DEFAULTS, ...cfg }, state }, { headers: { "Cache-Control": "no-store" } });
}

export async function PUT(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!b || typeof b !== "object") return NextResponse.json({ error: "bad request" }, { status: 400 });
  const rules: QosRule[] = [];
  const seen = new Set<string>();
  for (const r of (Array.isArray(b.rules) ? b.rules : []).slice(0, 16)) {
    if (!r || typeof r !== "object") continue;
    const o = r as Record<string, unknown>;
    const iface = String(o.iface ?? "").trim();
    if (!/^[A-Za-z0-9_.:-]{1,15}$/.test(iface) || iface === "lo" || seen.has(iface)) continue;
    seen.add(iface);
    rules.push({
      iface,
      bandwidth_mbps: Math.min(100_000, Math.max(1, Math.round(Number(o.bandwidth_mbps)) || 100)),
      overhead: o.overhead === "pppoe-ptm" ? "pppoe-ptm" : o.overhead === "none" ? "none" : "ethernet",
      diffserv: o.diffserv === "besteffort" ? "besteffort" : "diffserv4",
      nat: o.nat !== false,
    });
  }
  const next: QosCfg = { enabled: b.enabled === true, mode: b.mode === "fq_codel" ? "fq_codel" : "cake", rules };
  try {
    await withSettingsLock("qos", () => writeSettings("qos", next));
  } catch {
    return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 });
  }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `qos ${next.mode} (${rules.length} ifaces)` });
  return NextResponse.json(next);
}
