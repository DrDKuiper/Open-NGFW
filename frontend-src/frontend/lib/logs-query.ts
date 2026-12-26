import { MODS } from "@/lib/logs";
import type { Span } from "@/lib/logs-db";

// Parâmetros comuns do tempo real e do histórico: module, q, minutes ou since/until (ms).
export function span(p: URLSearchParams): Span {
  const n = (k: string) => Math.max(0, Math.floor(Number(p.get(k)) || 0));
  const minutes = Math.min(400 * 1440, n("minutes"));
  return {
    mod: MODS.some((m) => m.id === p.get("module")) ? String(p.get("module")) : "all", q: (p.get("q") ?? "").trim().toLowerCase().slice(0, 100),
    since: minutes ? Date.now() - minutes * 60_000 : n("since"), until: n("until"),
  };
}
