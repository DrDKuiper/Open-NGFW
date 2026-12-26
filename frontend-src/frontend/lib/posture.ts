import { http } from "@/lib/http";

// Integridade da configuração: verificações sobre o estado REAL do gateway. ok = null quando a fonte não respondeu
// (não conta como conforme nem como falha). Cada item leva à tela onde se resolve.
export type Severity = "high" | "medium" | "low";
export type Check = { id: string; severity: Severity; ok: boolean | null; title: string; why: string; href: string };

type Fix = { available: boolean; checks: { ok: boolean }[]; engine: { suricata: string; unbound: string; squid: string } | null };
type Mod = { id: string; enabled: boolean };
type Feed = { enabled: boolean; entry_count: number; last_error: string | null };
type Nic = { management: boolean; gateway: string | null };

const safe = async <T,>(p: Promise<T>): Promise<T | null> => { try { return await p; } catch { return null; } };
const json = <T,>(u: string) => fetch(u, { cache: "no-store" }).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json() as Promise<T>; });

export async function loadPosture(): Promise<Check[]> {
  const [fix, ips, wf, av, mods, feeds, rules, gws, integ, geo, met, sys] = await Promise.all([
    safe(json<Fix>("/fix/status")),
    safe(http<{ settings: { mode: string }; engine: { suricata_active: boolean } }>("/ips/overview")),
    safe(http<{ settings: { enabled: boolean; blocked_categories: string[]; safe_search: boolean } }>("/webfilter/settings")),
    safe(http<{ engine: { engine_reachable: boolean }; settings: { enabled: boolean } }>("/antivirus/status")),
    safe(http<Mod[]>("/discovery/modules")), safe(http<Feed[]>("/ngfw/threat-feeds")), safe(http<{ enabled?: boolean }[]>("/rules")),
    safe(http<{ status: string }[]>("/network/gateways")), safe(http<{ syslog?: { enabled: boolean } }>("/integrations")),
    safe(json<{ available: boolean; updated_at: string | null }>("/intel/status")),
    safe(http<{ disk_usage: number; memory_usage: number }>("/system/metrics")), safe(json<{ interfaces: Nic[] }>("/intel/interfaces")),
  ]);
  const fw = await safe(json<{ applied: boolean; changed: boolean }>("/intel/firewall"));
  const off = (id: string) => (mods ? !mods.find((m) => m.id === id)?.enabled : null);
  const cats = wf?.settings.blocked_categories ?? [];
  const c = (id: string, severity: Severity, ok: boolean | null, title: string, why: string, href: string): Check => ({ id, severity, ok, title, why, href });
  return [
    c("ips-on", "high", ips ? ips.engine.suricata_active : null, "Intrusion detection is running", "Without the engine, no attack is detected.", "/ips"),
    c("uplink", "high", gws ? gws.some((g) => g.status === "Online") : null, "The internet gateway answers", "Without it, updates and the proxy stop working.", "/network/routing-objects"),
    c("rules", "high", rules ? rules.length > 0 : null, "There are firewall rules registered", "With no rules, there is no policy to apply between the networks.", "/firewall/rules"),
    c("fw-on", "high", fw ? fw.applied : null, "The firewall rules are in effect and the gateway routes", "Registered rules only protect after being applied.", "/firewall/rules"),
    c("fw-new", "medium", fw ? !fw.changed : null, "There are no rule changes waiting to be applied", "What was changed in the panel is not on the gateway yet.", "/firewall/rules"),
    c("av", "high", av ? av.engine.engine_reachable && av.settings.enabled : null, "The antivirus engine answers", "Files are not checked while ClamAV is unavailable.", "/antivirus"),
    c("no-portscan", "high", off("port_scan"), "The backend does not scan the ports of internal hosts", "The scan connects to servers and sends HTTP requests to them without asking.", "/network/enrichment"),
    c("helper", "medium", fix ? fix.available && fix.checks.every((x) => x.ok) : null, "No pending correction on the gateway", "The gateway helper found something that it can fix.", "/firewall/states"),
    c("ips-block", "medium", ips ? ips.settings.mode === "ips" : null, "The IPS blocks attacks", "In IDS mode attacks are only recorded.", "/ips/settings"),
    c("dns-filter", "medium", wf && fix?.engine ? wf.settings.enabled && fix.engine.unbound === "active" : null, "The web filter is on", "Blocked domains are only refused while the filter and Unbound are active.", "/web-filter"),
    c("bad-cats", "medium", wf ? cats.includes("malware") && cats.includes("phishing") : null, "Malware and phishing sites are blocked", "These two categories should always be selected.", "/web-filter/categories"),
    c("proxy", "medium", fix?.engine ? fix.engine.squid === "active" : null, "The web proxy is running", "Machines pointed to the proxy lose web access while it is stopped.", "/proxy"),
    c("feeds", "medium", feeds ? feeds.some((f) => f.enabled) && feeds.filter((f) => f.enabled).every((f) => f.entry_count > 0 && !f.last_error) : null, "Reputation lists are synchronized", "An empty or failed list protects against nothing.", "/threats"),
    c("wan", "medium", sys ? sys.interfaces.some((n) => !n.management && n.gateway) : null, "Internet leaves through a WAN interface of its own", "Today internet access depends on the management interface.", "/network/interfaces"),
    c("no-sweep", "medium", off("subnet_discovery") === null ? null : !!off("subnet_discovery") && !!off("snmp"), "The backend does not sweep the network or query SNMP", "It probes the whole subnet every 15 minutes.", "/network/enrichment"),
    c("no-extgeo", "medium", off("geoip"), "Public addresses are not sent to third parties", "The backend module sends every public IP to ipwho.is; the offline database replaces it.", "/network/enrichment"),
    c("siem", "medium", integ ? !!integ.syslog?.enabled : null, "Alerts are sent to the SIEM", "If the gateway is lost, so are the records stored only on it.", "/siem-integration"),
    c("geo", "low", geo ? geo.available && !!geo.updated_at && Date.now() - new Date(geo.updated_at).getTime() < 45 * 86400_000 : null, "The offline GeoIP database is up to date", "Older than 45 days, countries and networks may be wrong.", "/network/enrichment"),
    c("safe", "low", wf ? wf.settings.safe_search : null, "Safe search is enforced", "Hides explicit results in Google, Bing and DuckDuckGo.", "/web-filter/safe-search"),
    c("res", "low", met ? met.disk_usage < 85 && met.memory_usage < 90 : null, "Disk and memory have room", "A full disk stops logs and engines.", "/system/configuration"),
  ];
}
