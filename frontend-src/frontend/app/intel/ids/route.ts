import { NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";
import { STATE } from "@/lib/settings-server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Placas que o Suricata inspeciona agora (gravado pelo ids.py depois de o motor subir). null = ainda não aplicado por ele.
export async function GET() {
  const s = await fs.readFile(path.join(STATE, "ids.json"), "utf8").then((x) => JSON.parse(x)).catch(() => null);
  return NextResponse.json({ applied: s && { mode: s.mode, ifaces: s.ifaces, at: s.at } }, { headers: { "Cache-Control": "no-store" } });
}
