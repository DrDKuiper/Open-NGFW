import { promises as fs } from "fs";
import { SESSION_COOKIE, readSession } from "@/lib/session";

// Trilha do próprio painel (entradas, falhas, saídas e ações pedidas). Nunca registra senha nem o usuário digitado
// numa falha: é comum digitar a senha no campo errado.
const FILE = process.env.GK_PANEL_LOG || "/var/log/gk-panel/panel.log";
export type PanelEvent = { event: "login_ok" | "login_fail" | "login_blocked" | "logout" | "action"; ip: string; user?: string; detail?: string };
export const clientAddr = (h: Headers) => (h.get("x-forwarded-for") || "").split(",").pop()?.trim() || "-";
export async function sessionUser(req: { cookies: { get(n: string): { value: string } | undefined } }): Promise<string | undefined> {
  return (await readSession(req.cookies.get(SESSION_COOKIE)?.value)) ?? undefined;
}
export async function panelLog(e: PanelEvent) {
  try { await fs.appendFile(FILE, JSON.stringify({ t: Date.now(), ...e }) + "\n", { mode: 0o640 }); } catch { /* sem a pasta, o painel segue funcionando */ }
}
