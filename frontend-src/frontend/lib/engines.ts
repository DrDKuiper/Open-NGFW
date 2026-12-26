// Acesso comum aos motores do gateway (IPS/Suricata, filtro web/Unbound, antivírus/ClamAV) pelas rotas reais do backend.
// As subpáginas usam isto para não repetir tipos nem a regra "o POST de configurações exige o objeto inteiro".
import { http } from "@/lib/http";

export type IpsSettings = {
  enabled: boolean; mode: "ids" | "ips"; queue_num: number; fail_open: boolean; monitored_interfaces: string[]; home_net: string[];
  disabled_categories: string[]; eve_log_path: string; eve_syslog_target: string; ruleset_et_open: boolean; disabled_sids: number[];
};
export type IpsOverview = { settings: IpsSettings; categories_available: string[]; engine: { suricata_active: boolean; eve_log_present: boolean } };
export type IpsAlert = {
  timestamp: string; threat_name: string; threat_type: string; signature_id: number | null; severity: string;
  src_ip: string; dst_ip: string; proto: string; action_taken: string;
};

export const ipsOverview = () => http<IpsOverview>("/ips/overview");
// "day" = últimas 24 h, sem os eventos do decodificador
export type IpsFeed = { alerts: IpsAlert[]; day: { counts: Record<"critical" | "high" | "medium" | "low", number>; groups: { alert: IpsAlert; n: number }[] } };
export async function ipsFeed(limit = 500): Promise<IpsFeed> {
  const r = await fetch(`/intel/ips-alerts?limit=${limit}`, { cache: "no-store" });
  if (!r.ok) throw new Error((await r.json().catch(() => null))?.error ?? `HTTP ${r.status}`);
  return r.json();
}
export const ipsAlerts = async (limit = 500) => (await ipsFeed(limit)).alerts;
// lê o estado atual e grava só o que mudou (o backend substitui o objeto inteiro)
export async function ipsSave(change: Partial<IpsSettings>): Promise<IpsSettings> {
  const cur = (await ipsOverview()).settings;
  return http<IpsSettings>("/ips/settings", { method: "POST", body: JSON.stringify({ ...cur, ...change }) });
}

// Categoria ET Open -> prefixo das assinaturas nos alertas ("emerging-malware" -> "ET MALWARE").
export function categoryPrefixes(cat: string): string[] {
  const base = `ET ${cat.replace(/^emerging-/, "").toUpperCase()}`;
  return cat === "emerging-botcc" ? [base, "ET CNC"] : [base];
}
export function alertCategory(a: IpsAlert, cats: string[]): string | null {
  const name = a.threat_name.toUpperCase();
  return cats.find((c) => categoryPrefixes(c).some((p) => name.startsWith(p + " "))) ?? null;
}
export const catLabel = (c: string) => c.replace(/^emerging-/, "").replace(/_/g, " ");

export const SEVERITY_CLASS: Record<string, string> = {
  critical: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  high: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  low: "bg-sky-500/15 text-sky-700 dark:text-sky-400",
};

export type WfSettings = { enabled: boolean; blocked_categories: string[]; blocked_domains: string[]; allowed_domains: string[]; safe_search: boolean; youtube_restrict: boolean };
export type WfCategory = { name: string; domains: number };
export type WfCheck = { domain: string; blocked: boolean; enabled: boolean; allowed_by: string | null; manual_rule: string | null; category: string | null };

export const wfGet = () => http<{ settings: WfSettings; lists_dir_present: boolean }>("/webfilter/settings");
export const wfCategories = () => http<WfCategory[]>("/webfilter/categories");
export const wfCheck = (domain: string) => http<WfCheck>(`/webfilter/check?domain=${encodeURIComponent(domain)}`);
export async function wfSave(change: Partial<WfSettings>): Promise<WfSettings> {
  const cur = (await wfGet()).settings;
  return http<WfSettings>("/webfilter/settings", { method: "POST", body: JSON.stringify({ ...cur, ...change }) });
}

export type AvStatus = { settings: { enabled: boolean; max_file_mb: number }; engine: { engine_reachable: boolean; version: string | null; detail?: string }; max_scan_bytes: number };
export type AvItem = { time: string; name: string; size: number; result: "clean" | "infected" | "error"; signature: string | null };
export const avStatus = () => http<AvStatus>("/antivirus/status");
export const avHistory = () => http<AvItem[]>("/antivirus/history");
export const avSave = (s: { enabled: boolean; max_file_mb: number }) => http("/antivirus/settings", { method: "POST", body: JSON.stringify(s) });

// "ClamAV 1.4.3/27500/Sun Dec 21 09:31:02 2026" -> motor, versão da base e data da base
export function parseClamVersion(v: string | null): { engine: string; db: string; dbDate: Date | null } | null {
  if (!v) return null;
  const [engine, db, date] = v.replace(/^ClamAV\s*/, "").split("/");
  const d = date ? new Date(date) : null;
  return { engine: engine || "?", db: db || "?", dbDate: d && !isNaN(d.getTime()) ? d : null };
}

export const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
export const lines = (v: string) => v.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
export const kb = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);

// Gera os arquivos e pede ao gk-ngfw-fix (root) para instalá-los e reiniciar o Suricata; espera o resultado.
type FixLast = { at: string; ok: boolean; summary: string } | null;
async function lastAction(id: string): Promise<FixLast> {
  const r = await fetch("/fix/status", { cache: "no-store" });
  if (!r.ok) return null;
  const s = (await r.json()) as { actions?: { id: string; last: FixLast }[] };
  return s.actions?.find((a) => a.id === id)?.last ?? null;
}
export async function applyEngines(onStep?: (s: "generate" | "apply") => void): Promise<{ ok: boolean; summary: string }> {
  const before = (await lastAction("engines-start").catch(() => null))?.at ?? "";
  onStep?.("generate");
  await http("/engines/generate", { method: "POST" });
  onStep?.("apply");
  const r = await fetch("/fix/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: "engines-start" }) });
  if (!r.ok) throw new Error("gk-ngfw-fix");
  const started = Date.now();
  while (Date.now() - started < 300_000) {
    await new Promise((res) => setTimeout(res, 2500));
    const l = await lastAction("engines-start").catch(() => null);
    if (l && l.at !== before) return { ok: l.ok, summary: l.summary };
  }
  return { ok: false, summary: "" };
}

// Eventos do decodificador do próprio Suricata (SID 22xxxxx, "SURICATA …"): sem IP, avisam de quadros que ele não
// entende (ex.: Ethertype de protocolos de camada 2 do hipervisor). Não são ataques.
export const isDecoderEvent = (a: IpsAlert) => a.threat_name.startsWith("SURICATA ") && a.signature_id != null && a.signature_id >= 2200000 && a.signature_id < 2300000;
export const dash = (v: string | null | undefined) => (!v || v === "-" ? "—" : v);
export function fmtTime(ts: string, locale: string) {
  const d = new Date(ts);
  return isNaN(d.getTime()) ? ts : d.toLocaleString(locale, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
