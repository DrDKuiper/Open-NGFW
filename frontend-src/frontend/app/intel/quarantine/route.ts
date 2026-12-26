import { NextRequest, NextResponse } from "next/server";
import { readSettings, readStateFile, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const MAC_RE = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/;
const IP_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const okIp = (s: string) => { const m = IP_RE.exec(s); return !!m && m.slice(1).every((x) => Number(x) < 256); };
const okNet = (s: string) => {
  const [ip, len] = s.split("/");
  if (!okIp(ip)) return false;
  if (len === undefined) return true;
  const n = Number(len);
  return Number.isInteger(n) && n >= 8 && n <= 32;
};
const okRem = (s: string) => {
  if (okNet(s)) return true;
  const idx = s.lastIndexOf(":");
  if (idx < 0) return false;
  const p = Number(s.slice(idx + 1));
  return okNet(s.slice(0, idx)) && Number.isInteger(p) && p >= 1 && p <= 65535;
};

type QHost = { target: string; kind: "ip" | "mac"; reason: string; added_at: number; expires_at: number | null; by: string };
type QCfg = { enabled: boolean; auto: boolean; auto_score: number; auto_hours: number; protected: string[]; remediation: string[]; hosts: QHost[] };

const DEFAULTS: QCfg = { enabled: true, auto: false, auto_score: 80, auto_hours: 4, protected: [], remediation: [], hosts: [] };

export async function GET() {
  const [cfg, live] = await Promise.all([
    readSettings<Partial<QCfg>>("quarantine", {}),
    readStateFile<Record<string, unknown> | null>("quarantine", null),
  ]);
  return NextResponse.json({ settings: { ...DEFAULTS, ...cfg }, state: live }, { headers: { "Cache-Control": "no-store" } });
}

export async function PUT(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!b || typeof b !== "object") return NextResponse.json({ error: "bad request" }, { status: 400 });
  const user = (await sessionUser(req)) ?? "admin";
  const strList = (v: unknown, fn: (x: string) => boolean, max: number) =>
    Array.from(new Set((Array.isArray(v) ? v : []).map((x) => String(x ?? "").trim().toLowerCase()).filter(fn))).slice(0, max);

  const hosts: QHost[] = [];
  const seen = new Set<string>();
  const now = Math.floor(Date.now() / 1000);
  for (const item of (Array.isArray(b.hosts) ? b.hosts : []).slice(0, 500)) {
    if (!item || typeof item !== "object") continue;
    const o = item as Record<string, unknown>;
    const target = String(o.target ?? "").trim().toLowerCase();
    const kind: "ip" | "mac" = o.kind === "mac" || MAC_RE.test(target) ? "mac" : "ip";
    if (kind === "mac" ? !MAC_RE.test(target) : !okIp(target)) continue;
    if (seen.has(`${kind}:${target}`)) continue;
    seen.add(`${kind}:${target}`);
    const exp = o.expires_at === null || o.expires_at === undefined ? null : Math.round(Number(o.expires_at));
    hosts.push({
      target,
      kind,
      reason: String(o.reason ?? "").trim().slice(0, 200) || "Isolado pelo operador",
      added_at: Number.isFinite(Number(o.added_at)) && Number(o.added_at) > 0 ? Math.round(Number(o.added_at)) : now,
      expires_at: exp && Number.isFinite(exp) ? exp : null,
      by: String(o.by ?? user).trim().slice(0, 64) || user,
    });
  }

  const next: QCfg = {
    enabled: b.enabled !== false,
    auto: b.auto === true,
    auto_score: Math.min(100, Math.max(50, Math.round(Number(b.auto_score)) || 80)),
    auto_hours: Math.min(168, Math.max(1, Math.round(Number(b.auto_hours)) || 4)),
    protected: strList(b.protected, (x) => MAC_RE.test(x) || okNet(x), 200),
    remediation: strList(b.remediation, okRem, 200),
    hosts,
  };

  try {
    await withSettingsLock("quarantine", () => writeSettings("quarantine", next));
  } catch {
    return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 });
  }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user, detail: `quarantine (${hosts.length} hosts)` });
  return NextResponse.json(next);
}
