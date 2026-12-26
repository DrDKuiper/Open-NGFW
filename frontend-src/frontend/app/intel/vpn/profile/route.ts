import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";
import { NAME } from "@/lib/vpn";
import { STATE } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Perfil .ovpn de um usuário (contém a chave dele): só com sessão, e fica registrado quem baixou.
export async function GET(req: NextRequest) {
  const name = req.nextUrl.searchParams.get("name") ?? "";
  if (!NAME.test(name)) return NextResponse.json({ error: "not found" }, { status: 404 });
  try {
    const text = await fs.readFile(path.join(STATE, "vpn-out", `${name}.ovpn`), "utf8");
    await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `vpn-profile ${name}` });
    return new NextResponse(text, { headers: { "Content-Type": "application/x-openvpn-profile", "Content-Disposition": `attachment; filename="${name}.ovpn"`, "Cache-Control": "no-store" } });
  } catch { return NextResponse.json({ error: "not found" }, { status: 404 }); }
}
