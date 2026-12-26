import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";
import { STATE } from "@/lib/settings-server";
import { enrich, geoStatus } from "@/lib/intel-server";
import { inbound } from "@/lib/logs-db";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// O que está valendo (gravado pelo geo.py) e quem entrou de fora nos últimos 7 dias, com país e operadora da base local.
export async function GET(req: NextRequest) {
  const applied = await fs.readFile(path.join(STATE, "geo.json"), "utf8").then((x) => JSON.parse(x)).catch(() => null);
  const db = await geoStatus();
  let sources = null;
  try {
    const list = await inbound(7); const who = await enrich(list.map((x) => x.src), { locale: req.nextUrl.searchParams.get("locale") ?? undefined });
    sources = list.map((x) => ({ ...x, cc: who[x.src]?.cc ?? null, org: who[x.src]?.org ?? null }));
  } catch { /* banco de logs fora: a tela avisa que não há prévia */ }
  return NextResponse.json({ applied, base: db.edition, available: db.country, sources }, { headers: { "Cache-Control": "no-store" } });
}
