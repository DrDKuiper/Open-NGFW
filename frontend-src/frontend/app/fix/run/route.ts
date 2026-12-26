import { NextRequest, NextResponse } from "next/server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";
import { requestFix } from "@/lib/fixes";

export const dynamic = "force-dynamic";

// Só registra o pedido; quem corrige é o gk-ngfw-fix (root), acionado pelo gk-ngfw-fix.path.
export async function POST(req: NextRequest) {
  let id = "";
  try {
    const b = (await req.json()) as { id?: unknown };
    id = typeof b.id === "string" ? b.id : "";
  } catch {
    return NextResponse.json({ error: "bad_request" }, { status: 400 });
  }
  try {
    if (!(await requestFix(id))) return NextResponse.json({ error: "unknown_fix" }, { status: 400 });
  } catch {
    return NextResponse.json({ error: "helper_unavailable" }, { status: 503 });
  }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: id });
  return NextResponse.json({ queued: id }, { status: 202 });
}
