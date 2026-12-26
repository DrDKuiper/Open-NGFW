import { NextRequest, NextResponse } from "next/server";
import { SESSION_COOKIE, readSession } from "@/lib/session";

export const dynamic = "force-dynamic";

// Quem está logado e até quando vale a sessão (nada de senha nem segredo).
export async function GET(req: NextRequest) {
  const token = req.cookies.get(SESSION_COOKIE)?.value;
  const user = await readSession(token);
  if (!user) return NextResponse.json({ user: null, via: "basic" }, { headers: { "Cache-Control": "no-store" } });
  let exp: number | null = null;
  try { exp = (JSON.parse(Buffer.from((token as string).split(".")[0], "base64url").toString("utf8")) as { exp?: number }).exp ?? null; } catch { exp = null; }
  return NextResponse.json({ user, via: "session", expires_at: exp ? new Date(exp * 1000).toISOString() : null }, { headers: { "Cache-Control": "no-store" } });
}
