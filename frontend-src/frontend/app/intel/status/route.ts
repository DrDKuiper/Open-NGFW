import { NextResponse } from "next/server";
import { geoStatus } from "@/lib/intel-server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET() {
  return NextResponse.json(await geoStatus(), { headers: { "Cache-Control": "no-store" } });
}
