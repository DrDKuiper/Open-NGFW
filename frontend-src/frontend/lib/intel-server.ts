import { promises as fsp, statSync } from "fs";
import { Resolver } from "dns/promises";
import { isIP } from "net";
import { Reader } from "mmdb-lib";

// Enriquecimento de IPs feito NO gateway: GeoIP/ASN pela base offline DB-IP Lite (instalada pelo gk-ngfw-fix
// geoip-update), DNS reverso pelo Unbound local e, para IPs internos, o que a descoberta do Open-NGFW já sabe
// (nome, fabricante pelo MAC, VLAN, portas). Nenhum IP é enviado a serviço externo.

const GEO_DIR = process.env.GK_GEOIP_DIR || "/var/lib/gk-ngfw-geoip";
const BACKEND = (process.env.OPEN_NGFW_BACKEND_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");

type Names = { en?: string; "pt-BR"?: string };
type CountryRec = { country?: { iso_code?: string; names?: Names }; continent?: { code?: string; names?: Names } };
type AsnRec = { autonomous_system_number?: number; autonomous_system_organization?: string };
type Db<T> = { reader: Reader<T & object> | null; mtime: number; checked: number; loading?: Promise<void> };
const dbs: { country: Db<CountryRec>; asn: Db<AsnRec> } = { country: { reader: null, mtime: 0, checked: 0 }, asn: { reader: null, mtime: 0, checked: 0 } };

async function db<K extends keyof typeof dbs>(kind: K) {
  const d = dbs[kind];
  const now = Date.now();
  if (now - d.checked > 60_000) {
    d.checked = now;
    d.loading = (async () => {
      const file = `${GEO_DIR}/dbip-${kind}-lite.mmdb`;
      try {
        const m = statSync(file).mtimeMs;
        if (m !== d.mtime) { d.reader = new Reader(await fsp.readFile(file)) as never; d.mtime = m; }
      } catch { d.reader = null; d.mtime = 0; }
    })();
  }
  await d.loading;
  return d.reader;
}

export type Scope = "public" | "private" | "loopback" | "link-local" | "multicast" | "cgnat" | "reserved";
function scopeOf(ip: string): Scope {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "private";
    if (a === 127) return "loopback";
    if (a === 169 && b === 254) return "link-local";
    if (a === 100 && b >= 64 && b <= 127) return "cgnat";
    if (a >= 224 && a <= 239) return "multicast";
    if (a === 0 || a >= 240) return "reserved";
    return "public";
  }
  const clean = ip.split("%")[0].toLowerCase();
  if (!isIP(clean)) return "reserved";
  const [left, right = ""] = clean.split("::");
  const hasDbl = clean.includes("::");
  const expand = (part: string): number[] => {
    if (!part) return [];
    const out: number[] = [];
    for (const tok of part.split(":")) {
      if (tok.includes(".")) {
        const oct = tok.split(".").map(Number);
        out.push((oct[0] << 8) | oct[1], (oct[2] << 8) | oct[3]);
      } else out.push(parseInt(tok, 16));
    }
    return out;
  };
  const l = expand(left), r = hasDbl ? expand(right) : [];
  const groups = [...l, ...Array(hasDbl ? Math.max(0, 8 - l.length - r.length) : 0).fill(0), ...r];
  if (groups.length === 8) {
    const allZero = (n: number) => groups.slice(0, n).every((g) => g === 0);
    if (allZero(8)) return "reserved"; // ::
    if (allZero(7) && groups[7] === 1) return "loopback"; // ::1
    if (allZero(5) && groups[5] === 0xffff) {
      return scopeOf(`${groups[6] >> 8}.${groups[6] & 255}.${groups[7] >> 8}.${groups[7] & 255}`);
    }
    if ((groups[0] & 0xffc0) === 0xfe80) return "link-local";
    if ((groups[0] & 0xfe00) === 0xfc00) return "private";
    if ((groups[0] & 0xff00) === 0xff00) return "multicast";
  }
  return "public";
}

// --- DNS reverso (Unbound local), com cache e tempo-limite curto
const resolver = new Resolver({ timeout: 1200, tries: 1 });
resolver.setServers([process.env.GK_RDNS_SERVER || "127.0.0.1"]);
const rdnsCache = new Map<string, { v: string | null; at: number }>();
async function rdns(ip: string): Promise<string | null> {
  const c = rdnsCache.get(ip);
  if (c && Date.now() - c.at < 30 * 60_000) return c.v;
  let v: string | null = null;
  try { v = (await resolver.reverse(ip))[0] ?? null; } catch { v = null; }
  if (rdnsCache.size > 20_000) rdnsCache.clear();
  rdnsCache.set(ip, { v, at: Date.now() });
  return v;
}

// --- hosts internos conhecidos pela descoberta do Open-NGFW (cache de 5 min)
type LocalHost = { hostname: string | null; vendor: string | null; mac: string | null; vlan: string | null; device_type: string | null; open_ports: number[]; last_seen: string | null };
let hostsCache: { at: number; ok: boolean; map: Map<string, LocalHost> } = { at: 0, ok: false, map: new Map() };
async function localHosts(): Promise<Map<string, LocalHost>> {
  const ttl = hostsCache.ok ? 5 * 60_000 : 10_000;
  if (Date.now() - hostsCache.at < ttl) return hostsCache.map;
  const map = new Map<string, LocalHost>();
  let ok = false;
  try {
    const r = await fetch(`${BACKEND}/api/discovery/hosts`, { headers: { Authorization: `Bearer ${process.env.OPEN_NGFW_API_TOKEN || ""}` }, cache: "no-store", signal: AbortSignal.timeout(8000) });
    if (r.ok) {
      ok = true;
      const d = (await r.json()) as { vlan_groups?: { hosts?: Record<string, unknown>[] }[] };
      for (const g of d.vlan_groups ?? []) for (const h of g.hosts ?? []) {
        const s = (k: string) => (typeof h[k] === "string" && h[k] ? (h[k] as string) : null);
        const ports = Array.isArray(h.open_ports) ? (h.open_ports as unknown[]).map((p) => (typeof p === "number" ? p : typeof p === "object" && p && "port" in p ? Number((p as { port: unknown }).port) : NaN)).filter((n) => Number.isFinite(n)) : [];
        if (s("ip_address")) map.set(s("ip_address") as string, { hostname: s("hostname"), vendor: s("vendor"), mac: s("mac_address"), vlan: s("vlan_name"), device_type: s("device_type"), open_ports: ports.slice(0, 20), last_seen: s("last_seen") });
      }
    }
  } catch { /* backend fora: segue sem dados locais */ }
  hostsCache = { at: Date.now(), ok, map: ok ? map : hostsCache.map };
  return hostsCache.map;
}

export type Intel = {
  ip: string; scope: Scope; cc: string | null; country: string | null; continent: string | null; asn: number | null; org: string | null;
  rdns?: string | null; local?: LocalHost | null;
};

export async function enrich(ips: string[], opts: { rdns?: boolean; locale?: string }): Promise<Record<string, Intel>> {
  const [cdb, adb] = await Promise.all([db("country"), db("asn")]);
  const lang = opts.locale === "en" ? "en" : "pt-BR";
  const hosts = ips.some((ip) => scopeOf(ip) === "private") ? await localHosts() : null;
  const out: Record<string, Intel> = {};
  await Promise.all(ips.map(async (ip) => {
    const scope = scopeOf(ip);
    const i: Intel = { ip, scope, cc: null, country: null, continent: null, asn: null, org: null };
    if (scope === "public") {
      try {
        const c = cdb?.get(ip) as CountryRec | null | undefined;
        i.cc = c?.country?.iso_code ?? null;
        i.country = c?.country?.names?.[lang] ?? c?.country?.names?.en ?? null;
        i.continent = c?.continent?.names?.[lang] ?? c?.continent?.names?.en ?? null;
        const a = adb?.get(ip) as AsnRec | null | undefined;
        i.asn = a?.autonomous_system_number ?? null;
        i.org = a?.autonomous_system_organization ?? null;
      } catch { /* IP fora da base */ }
    }
    if (scope === "private" && hosts) i.local = hosts.get(ip) ?? null;
    if (opts.rdns && scope !== "multicast" && scope !== "reserved") i.rdns = i.local?.hostname ?? (await rdns(ip));
    out[ip] = i;
  }));
  return out;
}

export async function geoStatus() {
  const [c, a] = await Promise.all([db("country"), db("asn")]);
  let info: { updated_at?: string; edition?: string; source?: string } = {};
  try { info = JSON.parse(await fsp.readFile(`${GEO_DIR}/info.json`, "utf8")); } catch { /* sem info */ }
  return {
    available: !!(c && a), country: !!c, asn: !!a,
    updated_at: typeof info.updated_at === "string" ? info.updated_at : null,
    edition: typeof info.edition === "string" ? info.edition : null,
    build_epoch: c ? Number(c.metadata.buildEpoch) : null,
  };
}

export const validIp = (s: unknown): s is string => typeof s === "string" && s.length <= 45 && isIP(s) !== 0;
