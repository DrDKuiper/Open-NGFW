import { http } from "@/lib/http";
import { AvItem, fmtTime, ipsFeed } from "@/lib/engines";

// O que pede atenção agora, de fontes reais. Usado na página de Alertas e na central de controle.
export type Level = "critical" | "warning" | "info";
export type Item = { level: Level; title: string; detail: string; href: string; at?: string };
type FixStatus = { available: boolean; checks: { id: string; ok: boolean; detail: string }[]; engine: { suricata: string; suricata_enabled: string; unbound: string }; actions: { id: string; last: { at: string; ok: boolean; summary: string } | null }[] };
type Metrics = { disk_usage: number; memory_usage: number; cpu_usage: number };
type Gw = { gateway: string; interface: string; status: string; loss_pct: number | null };
type Geo = { available: boolean; updated_at: string | null };


type T = (key: string, vars?: Record<string, string | number>) => string;
export async function loadAttention(t: T, locale: string): Promise<Item[]> {
  const out: Item[] = [];
  const safe = async <T,>(p: Promise<T>) => { try { return await p; } catch { return null; } };
  const [ips, av, fx, met, gws, geo] = await Promise.all([
    safe(ipsFeed(1)), safe(http<AvItem[]>("/antivirus/history")),
    safe(fetch("/fix/status", { cache: "no-store" }).then((r) => (r.ok ? (r.json() as Promise<FixStatus>) : null))),
    safe(http<Metrics>("/system/metrics")), safe(http<Gw[]>("/network/gateways")),
    safe(fetch("/intel/status", { cache: "no-store" }).then((r) => (r.ok ? (r.json() as Promise<Geo>) : null))),
  ]);
  // IPS: assinaturas de severidade alta/crítica, agrupadas
  for (const { alert: a, n } of ips?.day.groups ?? []) if (a.severity === "high" || a.severity === "critical") out.push({ level: a.severity === "critical" ? "critical" : "warning", title: a.threat_name, detail: t("{n} IPS alert(s) in 24 h · last from {src} to {dst}", { n, src: a.src_ip, dst: a.dst_ip }), href: "/ips/logs", at: a.timestamp });
  for (const x of (av ?? []).filter((x) => x.result === "infected").slice(0, 20)) out.push({ level: "critical", title: t("Malware detected: {sig}", { sig: x.signature ?? "?" }), detail: x.name, href: "/antivirus/quarantine", at: x.time });
  if (fx) {
    if (!fx.available) out.push({ level: "warning", title: t("Gateway helper not installed"), detail: t("Fix buttons and engine control need gk-ngfw-fix."), href: "/ips" });
    for (const c of fx.checks.filter((c) => !c.ok)) out.push({ level: "warning", title: t("Problem detected: {id}", { id: c.id }), detail: c.detail, href: "/firewall/states" });
    if (fx.engine?.suricata_enabled === "enabled" && fx.engine.suricata !== "active") out.push({ level: "critical", title: t("IPS engine is not running"), detail: t("Suricata is enabled but its state is \"{s}\".", { s: fx.engine.suricata }), href: "/ips" });
    if (fx.engine && fx.engine.unbound !== "active") out.push({ level: "warning", title: t("DNS / web filter is not running"), detail: t("Unbound state: {s}", { s: fx.engine.unbound }), href: "/web-filter" });
    for (const a of fx.actions) if (a.last && !a.last.ok && a.id !== "fw-check") out.push({ level: "warning", title: t("Last \"{id}\" run failed", { id: a.id }), detail: a.last.summary, href: a.id === "dns-apply" ? "/network/dns" : a.id === "geoip-update" ? "/network/enrichment" : a.id === "siem-apply" ? "/siem-integration" : a.id.startsWith("fw-") ? "/firewall/rules" : a.id.startsWith("net-") ? "/network/interfaces" : a.id.startsWith("proxy-") ? "/proxy" : "/ips", at: a.last.at });
  }
  if (met) {
    if (met.disk_usage >= 85) out.push({ level: met.disk_usage >= 95 ? "critical" : "warning", title: t("Disk almost full"), detail: `${met.disk_usage.toFixed(0)}%`, href: "/system/configuration" });
    if (met.memory_usage >= 90) out.push({ level: "warning", title: t("Memory almost full"), detail: `${met.memory_usage.toFixed(0)}%`, href: "/system/configuration" });
  }
  for (const g of (gws ?? []).filter((g) => g.status !== "Online")) out.push({ level: "critical", title: t("Gateway {gw} is not responding", { gw: g.gateway }), detail: `${g.interface} · ${t(g.status)}`, href: "/network/routing-objects" });
  if (geo && !geo.available) out.push({ level: "info", title: t("Offline GeoIP database not installed"), detail: t("Countries and networks of addresses will not be shown."), href: "/network/enrichment" });
  else if (geo?.updated_at && Date.now() - new Date(geo.updated_at).getTime() > 45 * 86400_000) out.push({ level: "info", title: t("GeoIP database is old"), detail: fmtTime(geo.updated_at, locale), href: "/network/enrichment" });
  const rank: Record<Level, number> = { critical: 0, warning: 1, info: 2 };
  out.sort((a, b) => rank[a.level] - rank[b.level] || (b.at ?? "").localeCompare(a.at ?? ""));
  return out;
}
