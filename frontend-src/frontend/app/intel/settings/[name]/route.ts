import { NextRequest, NextResponse } from "next/server";
import { checkLists } from "@/lib/lists";
import { readSettings, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const str = (v: unknown, n = 253) => (typeof v === "string" ? v.trim().slice(0, n) : "");
const list = (v: unknown) => (Array.isArray(v) ? v.map((x) => str(x, 60)).filter(Boolean).slice(0, 20) : []);
// só estes nomes e só estes campos
const SHAPE: Record<string, (b: Record<string, unknown>) => unknown> = {
  dns: (b) => ({ serve: b.serve === true, redirect: b.redirect === true, internal_domain: str(b.internal_domain), internal_servers: list(b.internal_servers) }),
  zones: (b) => {
    const seen = new Set(["LAN", "WAN", "DMZ"]);
    return { zones: (Array.isArray(b.zones) ? b.zones : []).map((z: { name?: unknown; about?: unknown }) => ({ name: str(z?.name, 15), about: str(z?.about, 200) })).filter((z) => /^[A-Z][A-Z0-9_-]{0,14}$/.test(z.name) && !seen.has(z.name) && seen.add(z.name)).slice(0, 50) };
  },
  geo: (b) => ({
    enabled: b.enabled === true, mode: b.mode === "allow" ? "allow" : "block", out: b.out === true && b.mode !== "allow",
    countries: Array.from(new Set((Array.isArray(b.countries) ? b.countries : []).filter((c): c is string => typeof c === "string" && /^[A-Z]{2}$/.test(c)))).sort().slice(0, 260),
    except: (Array.isArray(b.except) ? b.except : []).map((x) => str(x, 20)).filter((x) => /^[0-9./]{7,18}$/.test(x)).slice(0, 200),
  }),
  crowdsec: (b) => {
    const nets = (v: unknown, n: number) => Array.from(new Set((Array.isArray(v) ? v : []).map((x) => str(x, 20)).filter((x) => /^[0-9./]{7,18}$/.test(x)))).slice(0, n);
    return { enabled: b.enabled === true, ips: b.ips === true, hours: Math.min(8760, Math.max(1, Math.round(Number(b.hours)) || 4)), except: nets(b.except, 200), bans: nets(b.bans, 1000) };
  },
  lists: checkLists,
  av: (b) => ({ web: b.web === true, max_mb: Math.min(100, Math.max(1, Math.round(Number(b.max_mb)) || 25)) }),
};
type Ctx = { params: Promise<{ name: string }> };

export async function GET(_: NextRequest, { params }: Ctx) {
  const { name } = await params;
  if (!Object.keys(SHAPE).includes(name)) return NextResponse.json({ error: "not found" }, { status: 404 });
  return NextResponse.json(SHAPE[name](await readSettings<Record<string, unknown>>(name, {})), { headers: { "Cache-Control": "no-store" } });
}
export async function PUT(req: NextRequest, { params }: Ctx) {
  const { name } = await params;
  if (!Object.keys(SHAPE).includes(name)) return NextResponse.json({ error: "not found" }, { status: 404 });
  const b = await req.json().catch(() => null);
  if (!b || typeof b !== "object") return NextResponse.json({ error: "bad request" }, { status: 400 });
  let v: unknown;
  try { v = SHAPE[name](b as Record<string, unknown>); } catch { return NextResponse.json({ error: "bad request" }, { status: 400 }); }
  if (JSON.stringify(v).length > 900_000) return NextResponse.json({ error: "too large" }, { status: 413 });   // o gklib recusa acima de 1 MB
  try { await writeSettings(name, v); } catch { return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 }); }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `settings ${name}` });
  return NextResponse.json(v);
}
