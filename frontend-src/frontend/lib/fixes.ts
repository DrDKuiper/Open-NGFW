// Correções privilegiadas que o painel pode PEDIR (executadas por gk-ngfw-fix como root, fora deste processo).
// Só roda no servidor do Next: lê o estado gravado pelo ajudante e cria um arquivo vazio com o nome da correção.
import { promises as fs } from "fs";
import path from "path";

const STATE = process.env.GK_FIX_STATE || "/var/lib/gk-ngfw-fix";
export const FIX_IDS = ["conntrack"] as const;
export type FixId = (typeof FIX_IDS)[number];
// ações disparadas por botão (sem verificação própria): ligar/aplicar e parar os motores
export const ACTION_IDS = ["engines-start", "suricata-stop", "dns-apply", "geoip-update", "siem-apply", "proxy-apply", "proxy-stop", "net-apply", "net-confirm", "net-rollback", "fw-check", "fw-apply", "fw-confirm", "fw-rollback", "fw-off", "route-apply", "vpn-apply", "dnsnet-apply", "av-apply", "av-update", "geo-apply", "crowdsec-apply", "quarantine-apply", "webhook-apply", "antidoh-apply", "qos-apply"] as const;
export type ActionId = (typeof ACTION_IDS)[number];
export type TaskResult = { at: string; ok: boolean; summary: string };

export type FixCheck = { id: FixId; ok: boolean; detail: string; fixable: boolean; last_fix: { at: string; ok: boolean } | null };
export type EngineState = { suricata: string; suricata_enabled: string; unbound: string; squid: string };
export type FixStatus = {
  available: boolean; updated_at: string | null; checks: FixCheck[];
  engine: EngineState | null; actions: { id: ActionId; last: TaskResult | null }[];
};

const str = (v: unknown, max = 200) => (typeof v === "string" ? v.slice(0, max) : "");
function task(v: unknown): TaskResult | null {
  const o = v as { at?: unknown; ok?: unknown; summary?: unknown } | null;
  return o && typeof o.at === "string" ? { at: o.at, ok: o.ok === true, summary: str(o.summary) } : null;
}

export async function readFixStatus(): Promise<FixStatus> {
  try {
    const raw = JSON.parse(await fs.readFile(path.join(STATE, "status.json"), "utf8")) as { updated_at?: unknown; checks?: unknown; engine?: unknown; actions?: unknown };
    const eng = raw.engine as Record<string, unknown> | undefined;
    const acts = Array.isArray(raw.actions) ? (raw.actions as { id?: unknown; last?: unknown }[]) : [];
    const checks = Array.isArray(raw.checks) ? raw.checks : [];
    return {
      available: true,
      updated_at: typeof raw.updated_at === "string" ? raw.updated_at : null,
      checks: checks
        .filter((c): c is Record<string, unknown> => !!c && typeof c === "object" && FIX_IDS.includes((c as { id: FixId }).id))
        .map((c) => {
          const lf = c.last_fix as { at?: unknown; ok?: unknown } | null;
          return {
            id: c.id as FixId,
            ok: c.ok === true,
            detail: typeof c.detail === "string" ? c.detail.slice(0, 300) : "",
            fixable: c.fixable === true,
            // o log completo fica no servidor; o painel só recebe quando e se deu certo
            last_fix: lf && typeof lf.at === "string" ? { at: lf.at, ok: lf.ok === true } : null,
          };
        }),
      engine: eng ? { suricata: str(eng.suricata, 20), suricata_enabled: str(eng.suricata_enabled, 20), unbound: str(eng.unbound, 20), squid: str(eng.squid, 20) } : null,
      actions: ACTION_IDS.map((id) => ({ id, last: task(acts.find((a) => a.id === id)?.last) })),
    };
  } catch {
    return { available: false, updated_at: null, checks: [], engine: null, actions: [] };
  }
}

export async function requestFix(id: string): Promise<boolean> {
  if (![...FIX_IDS, ...ACTION_IDS].includes(id as FixId | ActionId)) return false;
  await fs.writeFile(path.join(STATE, "requests", id), "", { mode: 0o660 });
  return true;
}
