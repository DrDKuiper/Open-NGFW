import { NextResponse } from "next/server";
import { readFixStatus } from "@/lib/fixes";

export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json(await readFixStatus(), { headers: { "Cache-Control": "no-store" } });
}
