import { NextResponse } from "next/server";
import { promises as fs } from "fs";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Fim do log do Squid (formato "gk" definido pelo gk-ngfw-fix proxy-apply). O painel só lê.
const LOG = process.env.GK_PROXY_LOG || "/var/log/squid/gk/access.log";
const MAX = 1_000_000;

export async function GET() {
  try {
    const f = await fs.open(LOG, "r");
    try {
      const { size } = await f.stat();
      const len = Math.min(size, MAX);
      const buf = Buffer.alloc(len);
      await f.read(buf, 0, len, size - len);
      const lines = buf.toString("utf8").split("\n");
      if (size > len) lines.shift(); // primeira linha cortada
      const rows = lines.map((l) => l.split(" ")).filter((p) => p.length >= 7).slice(-1000).reverse()
        .map(([ts, client, result, status, bytes, method, url]) => ({
          ts: Number(ts) * 1000, client, result, status: Number(status), bytes: Number(bytes), method,
          url: url.slice(0, 500), denied: result.includes("DENIED"),
        }));
      return NextResponse.json({ available: true, rows }, { headers: { "Cache-Control": "no-store" } });
    } finally {
      await f.close();
    }
  } catch {
    return NextResponse.json({ available: false, rows: [] }, { headers: { "Cache-Control": "no-store" } });
  }
}
