import { NextRequest, NextResponse } from "next/server";
import { enrich, validIp } from "@/lib/intel-server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST {ips: string[] (até 500), rdns?: boolean, locale?: "en"|"pt-BR"} -> {results: {ip: Intel}}
export async function POST(req: NextRequest) {
  let body: unknown;
  try { body = await req.json(); } catch { return NextResponse.json({ error: "JSON inválido" }, { status: 400 }); }
  const b = body as { ips?: unknown; rdns?: unknown; locale?: unknown };
  if (!Array.isArray(b.ips)) return NextResponse.json({ error: "ips deve ser uma lista" }, { status: 400 });
  const ips = Array.from(new Set(b.ips.filter(validIp))).slice(0, 500);
  const rdns = b.rdns === true && ips.length <= 50; // DNS reverso só em lotes pequenos (detalhes)
  const results = await enrich(ips, { rdns, locale: b.locale === "en" ? "en" : "pt-BR" });
  return NextResponse.json({ results }, { headers: { "Cache-Control": "no-store" } });
}
