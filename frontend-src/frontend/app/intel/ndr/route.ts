import { NextRequest, NextResponse } from "next/server";
import { ndrReport } from "@/lib/ndr-db";
import { readStateFile } from "@/lib/settings-server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET(req: NextRequest) {
  const hours = Number(req.nextUrl.searchParams.get("hours")) || 24;
  const locale = req.nextUrl.searchParams.get("locale") ?? undefined;
  try {
    const [report, qState] = await Promise.all([
      ndrReport(hours, locale),
      readStateFile<{ hosts?: { target: string; kind: string }[] }>("quarantine", {}),
    ]);
    const quarantined = (qState.hosts ?? []).map((h) => h.target);
    return NextResponse.json({ ...report, quarantined }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json(
      { available: false, hours: [6, 24, 72].includes(hours) ? hours : 24, summary: { hosts_at_risk: 0, critical: 0, beacons: 0, exfil: 0, scans: 0 }, hosts: [], beacons: [], exfil: [], scans: [], quarantined: [] },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
}
