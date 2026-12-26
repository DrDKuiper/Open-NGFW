import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";
import { readSettings, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Números publicados pelo gk-ngfw-agent a cada 5 s (contadores do nftables, links, VPN e serviços).
// "Zerar" não mexe no kernel: guarda o valor do momento e desconta dele nas telas.
type Pair = [number, number];
type Base = Record<string, { v: Pair; at: number }>;
const load = async () => JSON.parse(await fs.readFile("/run/gk-ngfw/stats.json", "utf8")) as { at: number; counters: Record<string, Pair> };

export async function GET() {
  try {
    const [d, base] = await Promise.all([load(), readSettings<Base>("counters", {})]);
    const counters: Record<string, Pair> = {}, since: Record<string, number> = {};
    for (const [k, v] of Object.entries(d.counters ?? {})) {
      const b = base[k]; const use = b && v[0] >= b.v[0] && v[1] >= b.v[1];       // menor que a base: o contador recomeçou
      counters[k] = use ? [v[0] - b.v[0], v[1] - b.v[1]] : v; if (use) since[k] = b.at;
    }
    return NextResponse.json({ ...d, counters, since, fresh: Date.now() / 1000 - d.at < 30 }, { headers: { "Cache-Control": "no-store" } });
  } catch { return NextResponse.json({ error: "agent unavailable" }, { status: 503 }); }
}
export async function POST(req: NextRequest) {
  const id = String(((await req.json().catch(() => null)) as { reset?: unknown } | null)?.reset ?? "");
  if (!/^(all|\d{1,12})$/.test(id)) return NextResponse.json({ error: "bad request" }, { status: 400 });
  try {
    await withSettingsLock("counters", async () => {
      const [d, old] = await Promise.all([load(), readSettings<Base>("counters", {})]);
      const out: Base = {}, at = Math.round(Date.now() / 1000);
      for (const [k, v] of Object.entries(d.counters ?? {})) if (id === "all" ? /^r\d+_[or]$/.test(k) : k === `r${id}_o` || k === `r${id}_r`) out[k] = { v, at }; else if (old[k]) out[k] = old[k];
      await writeSettings("counters", out);
    });
    await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `counters-reset ${id}` });
    return NextResponse.json({ ok: true });
  } catch { return NextResponse.json({ error: "agent unavailable" }, { status: 503 }); }
}
