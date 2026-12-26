import { NextRequest, NextResponse } from "next/server";
import { publicView, readVpn, shape } from "@/lib/vpn-server";
import { readStateFile, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET() {
  const info = await readStateFile<{ wg_pubkey?: string }>("vpn", {});
  return NextResponse.json({ ...publicView(await readVpn()), wg_pubkey: info.wg_pubkey ?? null }, { headers: { "Cache-Control": "no-store" } });
}
export async function PUT(req: NextRequest) {
  const b = await req.json().catch(() => null);
  if (!b || typeof b !== "object") return NextResponse.json({ error: "bad request" }, { status: 400 });
  let v;
  try {
    v = await withSettingsLock("vpn", async () => {
      const next = shape(b, await readVpn());
      await writeSettings("vpn", next);
      return next;
    });
  } catch { return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 }); }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: "settings vpn" });
  return NextResponse.json(publicView(v));
}
