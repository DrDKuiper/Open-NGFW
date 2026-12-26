import { NextRequest, NextResponse } from "next/server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";
import { BASE, cookiePath } from "@/lib/base";
import { SESSION_COOKIE } from "@/lib/session";

export const dynamic = "force-dynamic";

// Encerra a sessão: apaga o cookie e volta para a tela de login. Só POST (um link GET poderia deslogar por engano).
export async function POST(req: NextRequest) {
  await panelLog({ event: "logout", ip: clientAddr(req.headers), user: await sessionUser(req) });
  // Location relativo (o Next montaria a URL absoluta com "localhost")
  const res = new NextResponse(null, { status: 303, headers: { Location: `${BASE}/login?saiu=1` } });
  const secure = req.headers.get("x-forwarded-proto") === "https" || req.nextUrl.protocol === "https:";
  res.cookies.set(SESSION_COOKIE, "", { httpOnly: true, sameSite: "strict", secure, path: cookiePath(req.headers), maxAge: 0 });
  return res;
}
