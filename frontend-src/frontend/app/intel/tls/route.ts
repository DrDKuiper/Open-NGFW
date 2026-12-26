import { NextRequest, NextResponse } from "next/server";
import { X509Certificate } from "crypto";
import { existsSync, promises as fs } from "fs";
import path from "path";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Certificado em uso e a autoridade local (parte pública) para instalar nas estações. ?ca=1 baixa a autoridade.
const DIR = process.env.GK_TLS_DIR || "/etc/gk-ngfw-tls";

export async function GET(req: NextRequest) {
  try {
    const caBuf = await fs.readFile(path.join(DIR, "ca.crt")).catch(() => null);
    if (req.nextUrl.searchParams.has("ca")) {
      if (!caBuf) return NextResponse.json({ error: "ca unavailable" }, { status: 404 });
      return new NextResponse(new Uint8Array(caBuf), { headers: { "Content-Type": "application/x-x509-ca-cert", "Content-Disposition": 'attachment; filename="gatekeeper-ca.crt"' } });
    }
    const custom = existsSync(path.join(DIR, "custom.crt")) && existsSync(path.join(DIR, "custom.key"));
    const crt = new X509Certificate(await fs.readFile(path.join(DIR, custom ? "custom.crt" : "panel.crt")));
    const names = (crt.subjectAltName ?? "").replace(/IP Address:|DNS:/g, "").split(", ").map((s) => s.trim()).filter(Boolean);
    return NextResponse.json({ custom, names, valid_to: new Date(crt.validTo).toISOString(), ca_fingerprint: caBuf ? new X509Certificate(caBuf).fingerprint256 : null }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "certificate unavailable" }, { status: 503 });
  }
}
