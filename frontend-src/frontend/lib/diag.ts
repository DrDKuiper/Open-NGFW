// Ferramentas de diagnóstico: tipos comuns ao servidor (app/intel/diag) e à tela (/diagnostics).
export type Tool = "ping" | "trace" | "dns" | "ports" | "http" | "route";
export type Hop = { n: number; host: string; loss: number; avg: number; best: number; worst: number };
export type PortRes = { port: number; state: "open" | "refused" | "silent" | "unreachable"; ms: number };
// cada linha do fluxo de resposta é um destes objetos em JSON
export type Msg =
  | { k: "resolved"; name: string; ip: string } | { k: "line"; text: string } | { k: "hop"; hop: Hop } | { k: "port"; port: PortRes }
  | { k: "ping"; sent: number; received: number; min?: number; avg?: number; max?: number }
  | { k: "dns"; status: string; ms: number; server: string; answers: { name: string; ttl: string; type: string; data: string }[] }
  | { k: "http"; status: number; ms: number; location?: string; server?: string; cert?: { subject: string; issuer: string; until: string; days: number; trusted: boolean; reason?: string } }
  | { k: "route"; dev: string; gateway: string | null; source: string | null }
  | { k: "error"; code: "resolve" | "refused" | "timeout" | "unreachable" | "failed"; text?: string } | { k: "end" };
export const RECORDS = ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT"];
export function parsePorts(s: string): number[] | null {
  const out = new Set<number>();
  for (const p of s.split(/[\s,;]+/).filter(Boolean)) {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p); if (!m) return null;
    const a = Number(m[1]), b = Number(m[2] ?? m[1]); if (a < 1 || b > 65535 || b < a || b - a > 49) return null;
    for (let i = a; i <= b; i++) out.add(i);
  }
  return out.size && out.size <= 50 ? Array.from(out).sort((a, b) => a - b) : null;
}
