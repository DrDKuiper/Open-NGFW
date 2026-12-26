import { NextResponse } from "next/server";
import { execFile } from "child_process";
import { promises as fs } from "fs";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Lido do cabeçalho de cada base ("ClamAV-VDB:data:versão:assinaturas:…"), sem depender do clamd responder.
const DIR = "/var/lib/clamav";
export async function GET() {
  const bases = (await Promise.all(["main", "daily", "bytecode"].map(async (name) => {
    for (const ext of ["cld", "cvd"]) {
      try {
        const f = await fs.open(`${DIR}/${name}.${ext}`, "r");
        try {
          const b = Buffer.alloc(512); await f.read(b, 0, 512, 0); const st = await f.stat();
          const m = /^ClamAV-VDB:(\d+ \w+ \d+) (\d\d)-(\d\d) ([+-]\d{4}):(\d+):(\d+):/.exec(b.toString("latin1"));
          if (m) return { name, version: Number(m[5]), signatures: Number(m[6]), built: new Date(`${m[1]} ${m[2]}:${m[3]} ${m[4]}`).toISOString(), checked: st.mtime.toISOString(), bytes: st.size };
        } finally { await f.close(); }
      } catch { /* tenta a outra extensão */ }
    }
    return null;
  }))).filter(Boolean);
  const engine = await new Promise<string | null>((ok) => execFile("/usr/bin/dpkg-query", ["-W", "-f", "${Version}", "clamav-daemon"], { timeout: 3000 }, (e, o) => ok(e ? null : String(o).split("+")[0].split("-")[0])));
  return NextResponse.json({ engine, bases }, { headers: { "Cache-Control": "no-store" } });
}
