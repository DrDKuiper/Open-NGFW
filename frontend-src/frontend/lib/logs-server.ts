import { promises as fs } from "fs";
import { Ev, Mod } from "@/lib/logs";
import { Span, history, isIp } from "@/lib/logs-db";
import { SOURCES, Source, backend } from "@/lib/log-parse";

// Tempo real: cada arquivo de log é acompanhado do fim. O histórico vem do banco; sem ele, do final dos próprios arquivos.
const LAG = 1_000_000;             // com o banco no ar, basta o trecho que ele ainda não gravou

// Eventos de administração do backend (regras criadas, alteradas…): não há arquivo, só a API.
async function backendEvents(): Promise<Ev[]> {
  try {
    const r = await fetch(`${process.env.OPEN_NGFW_BACKEND_URL || "http://127.0.0.1:3000"}/api/logs?limit=200`, { cache: "no-store", headers: { Authorization: `Bearer ${process.env.OPEN_NGFW_API_TOKEN}` }, signal: AbortSignal.timeout(8000) });
    if (!r.ok) return [];
    return ((await r.json()) as Parameters<typeof backend>[0][]).map(backend);
  } catch { return []; }
}

const wanted = (e: Ev, w: Span) => (w.mod === "all" || e.mod === w.mod) && e.t >= w.since && (!w.until || e.t <= w.until) && (!w.q || (isIp(w.q) ? e.src === w.q || e.dst === w.q : [e.src, e.dst, e.dport, e.sport, e.proto, e.text, e.rule, e.user, e.in, e.out].some((v) => v !== undefined && String(v).toLowerCase().includes(w.q))));

// Lê o histórico recente e depois só o que for acrescentado. Aguenta rotação (arquivo menor ou trocado).
export class Follower {
  private pos = new Map<string, { ino: number; at: number; rest: string }>();
  private seen = new Set<string>();
  private last = 0;
  constructor(private want: Span) {}
  private sources() { return SOURCES.filter((s) => this.want.mod === "all" || s.mods.includes(this.want.mod as Mod)); }
  private take(s: Source, lines: string[], max: number): Ev[] {
    const out: Ev[] = [];
    for (let i = lines.length - 1; i >= 0 && out.length < max; i--) {
      const l = lines[i]; if (!l || (s.pre && !s.pre(l))) continue;
      try { const e = s.parse(l); if (e && wanted(e, this.want)) out.push(e); } catch { /* linha incompleta */ }
    }
    return out;
  }
  private async chunk(file: string, from: number, to: number) {
    const f = await fs.open(file, "r");
    try { const b = Buffer.alloc(to - from); const { bytesRead } = await f.read(b, 0, b.length, from); return b.subarray(0, bytesRead).toString("utf8"); } finally { await f.close(); }
  }
  async start(limit: number): Promise<Ev[]> {
    const db = await history(this.want, limit).catch(() => null);
    const all: Ev[] = db ?? [];
    for (const s of this.sources()) {
      try {
        const st = await fs.stat(s.file); const from = Math.max(0, st.size - (db ? Math.min(LAG, s.tail) : s.tail));
        const lines = (await this.chunk(s.file, from, st.size)).split("\n"); if (from) lines.shift();
        this.pos.set(s.file, { ino: st.ino, at: st.size, rest: lines.pop() ?? "" });
        all.push(...this.take(s, lines, limit));
      } catch { /* fonte ausente */ }
    }
    all.push(...(await this.admin()));
    const have = new Set<string>();
    return all.sort((a, b) => b.t - a.t).filter((e) => !have.has(e.id) && have.add(e.id)).slice(0, limit);
  }
  private async admin(): Promise<Ev[]> {
    if (!["all", "admin"].includes(this.want.mod) || Date.now() - this.last < 3000) return [];
    this.last = Date.now();
    return (await backendEvents()).filter((e) => !this.seen.has(e.id) && this.seen.add(e.id) && wanted(e, this.want));
  }
  async next(): Promise<Ev[]> {
    const all: Ev[] = [];
    for (const s of this.sources()) {
      try {
        const st = await fs.stat(s.file); let p = this.pos.get(s.file);
        if (!p || p.ino !== st.ino || st.size < p.at) p = { ino: st.ino, at: 0, rest: "" };
        if (st.size === p.at) { this.pos.set(s.file, p); continue; }
        const from = Math.max(p.at, st.size - 5_000_000);       // muito atrasado: pula para o presente
        const skipped = from > p.at;
        const lines = ((skipped ? "" : p.rest) + (await this.chunk(s.file, from, st.size))).split("\n");
        if (skipped) lines.shift();
        const rest = lines.pop() ?? "";
        this.pos.set(s.file, { ino: st.ino, at: st.size, rest: rest.length > 1_000_000 ? "" : rest });
        all.push(...this.take(s, lines, 1000));
      } catch { /* fonte ausente */ }
    }
    all.push(...(await this.admin()));
    return all.sort((a, b) => b.t - a.t);
  }
}
