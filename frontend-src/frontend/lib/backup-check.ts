// Confere uma restauração: compara o arquivo de backup com o que ficou gravado de fato. O backend responde "restored" mesmo
// quando ignora seções inteiras, por isso a resposta dele não serve de prova.
type Item = Record<string, unknown>;
export type CheckRow = { section: string; total: number; ok: number; missing: string[]; different: string[]; extra: number };

const txt = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const byName = (i: Item) => txt(i.name);
// o que identifica cada item (os ids mudam a cada restauração) e, onde só parte dos campos importa, quais comparar
const LISTS: Record<string, { key: (i: Item) => string; fields?: string[] }> = {
  firewall_rules: { key: byName },
  nat_rules: { key: (i) => [i.nat_type, i.interface, i.original_ip, i.original_port_spec ?? i.original_port].map(txt).filter(Boolean).join(" ") },
  interfaces: { key: byName },
  vlans: { key: (i) => `${txt(i.name)} (${txt(i.vlan_id)})`, fields: ["parent_interface", "subnet_cidr"] },
  static_routes: { key: (i) => `${txt(i.destination)} via ${txt(i.gateway)}`, fields: ["interface", "metric"] },
  gateways: { key: byName },
  gateway_groups: { key: byName },
  address_objects: { key: byName },
  service_objects: { key: byName },
  shaper_policies: { key: byName },
  dns_overrides: { key: (i) => `${txt(i.hostname)}.${txt(i.domain)} ${txt(i.record_type)}` },
  dhcp_scopes: { key: (i) => txt(i.name ?? i.interface_name ?? i.id) },
  dhcp_static_leases: { key: (i) => txt(i.mac_address ?? i.hostname ?? i.id) },
  threat_feeds: { key: byName },
};
const VOLATILE = new Set(["id", "created_at", "updated_at", "hit_count", "status", "last_renewed", "last_synced", "last_error", "entry_count"]);
const VALUES = ["outbound_nat_mode", "ids_settings", "integrations"];

const canon = (v: unknown): string =>
  Array.isArray(v) ? `[${v.map(canon).join(",")}]`
    : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${k}:${canon((v as Item)[k])}`).join(",")}}`
      : v === "" || v === undefined ? "null" : JSON.stringify(v);
const isItem = (v: unknown): v is Item => !!v && typeof v === "object" && !Array.isArray(v);
const same = (a: Item, b: Item, fields?: string[]) =>
  (fields ?? Object.keys(a).filter((k) => !VOLATILE.has(k) && k in b)).every((k) => canon(a[k]) === canon(b[k]));

export function checkRestore(file: Item, now: Item): CheckRow[] {
  const rows: CheckRow[] = [];
  for (const [section, { key, fields }] of Object.entries(LISTS)) {
    if (!Array.isArray(file[section])) continue;
    const want = (file[section] as unknown[]).filter(isItem);
    const have = (Array.isArray(now[section]) ? (now[section] as unknown[]) : []).filter(isItem);
    const left = [...have];
    const row: CheckRow = { section, total: want.length, ok: 0, missing: [], different: [], extra: 0 };
    const rest = want.filter((w) => {
      const i = left.findIndex((h) => key(h) === key(w) && same(w, h, fields));
      if (i < 0) return true;
      left.splice(i, 1); row.ok++;
      return false;
    });
    for (const w of rest) {
      const i = left.findIndex((h) => key(h) === key(w));
      if (i < 0) row.missing.push(key(w)); else { left.splice(i, 1); row.different.push(key(w)); }
    }
    row.extra = left.length;
    if (row.total || row.extra) rows.push(row);
  }
  for (const section of VALUES) {
    if (file[section] === undefined || file[section] === null) continue;
    const ok = canon(file[section]) === canon(now[section]);
    rows.push({ section, total: 1, ok: ok ? 1 : 0, missing: [], different: ok ? [] : [""], extra: 0 });
  }
  if (isItem(file.gk_settings)) {
    const src = file.gk_settings, cur = isItem(now.gk_settings) ? now.gk_settings : {};
    const row: CheckRow = { section: "gk_settings", total: 0, ok: 0, missing: [], different: [], extra: 0 };
    for (const [name, v] of Object.entries(src)) {
      row.total++;
      if (!(name in cur)) row.missing.push(name); else if (canon(v) === canon(cur[name])) row.ok++; else row.different.push(name);
    }
    if (row.total) rows.push(row);
  }
  return rows;
}
export const isComplete = (rows: CheckRow[]) => rows.every((r) => r.ok === r.total);
