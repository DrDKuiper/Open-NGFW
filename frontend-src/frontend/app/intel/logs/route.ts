import { NextRequest } from "next/server";
import { Follower } from "@/lib/logs-server";
import { storage } from "@/lib/logs-db";
import { span } from "@/lib/logs-query";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Logs ao vivo por Server-Sent Events: primeiro o histórico recente, depois cada linha nova em até ~1 s.
let open = 0;
const MAX_OPEN = 20;
const LIFE_MS = 15 * 60_000;       // o navegador reconecta sozinho; assim a sessão é conferida de novo

export async function GET(req: NextRequest) {
  const p = req.nextUrl.searchParams;
  const want = span(p);
  if (open >= MAX_OPEN) return new Response("too many viewers", { status: 503 });
  const f = new Follower(want);
  const enc = new TextEncoder();
  let stop = false, counted = true; open++;
  const end = () => { stop = true; if (counted) { counted = false; open--; } };
  req.signal.addEventListener("abort", end, { once: true });
  const stream = new ReadableStream({
    async start(c) {
      const send = (event: string, data: unknown) => c.enqueue(enc.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
      try {
        send("history", await f.start(500));
        send("store", await storage());
        if (want.until) return; // período fechado: nada novo entra
        const until = Date.now() + LIFE_MS; let quiet = 0;
        while (!stop && Date.now() < until) {
          await new Promise((r) => setTimeout(r, 800));
          if (stop) break;
          const rows = await f.next();
          if (rows.length) { send("rows", rows.slice(0, 500)); quiet = 0; } else if (++quiet >= 15) { c.enqueue(enc.encode(": vivo\n\n")); quiet = 0; }
        }
      } catch { /* navegador saiu */ } finally { end(); try { c.close(); } catch { /* já fechado */ } }
    },
    cancel: end,
  });
  return new Response(stream, { headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no" } });
}
