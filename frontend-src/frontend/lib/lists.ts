import type { Extra } from "@/lib/rule-extra";

// Listas reutilizáveis (settings/lists.json). Uma regra cita a lista como "@Nome"; o fix/ruleextra.py troca pelos itens ao aplicar.
export type Kind = "ip" | "port" | "mac";
export type Item = { v: string; c?: string };
export type List = { name: string; kind: Kind; about: string; items: Item[] };
export const KINDS: Record<Kind, string> = { ip: "Addresses", port: "Ports", mac: "MAC addresses" };
export const MAX_ITEMS = 5000;
export const LIST_NAME = new RegExp("^[\\p{L}\\p{N}][\\p{L}\\p{N} _.-]{0,39}$", "u");

const ip4 = (s: string) => { const p = s.split("."); return p.length === 4 && p.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && +x <= 255) ? p.reduce((a, b) => a * 256 + +b, 0) : null; };
export const isV4 = (s: string) => { const [a, b, ...r] = s.split("/"); return !r.length && ip4(a) !== null && (b === undefined || (/^\d{1,2}$/.test(b) && +b <= 32)); };
// valor normalizado, ou null se não serve para o tipo
export function clean(kind: Kind, raw: string): string | null {
  const s = raw.trim();
  if (kind === "mac") { const m = s.toLowerCase().replace(/-/g, ":"); return /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(m) ? m : null; }
  if (kind === "port") { const m = s.match(/^(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?$/); if (!m) return null; const a = +m[1], b = +(m[2] ?? m[1]); return a >= 1 && b <= 65535 && a <= b ? (m[2] ? `${a}-${b}` : `${a}`) : null; }
  if (isV4(s)) return s;
  const [a, b, ...r] = s.split("-").map((x) => x.trim()); if (r.length || b === undefined) return null;
  const x = ip4(a), y = ip4(b); return x !== null && y !== null && x <= y ? `${a}-${b}` : null;
}
// texto colado (vírgula, ponto e vírgula ou linha) -> itens; espaço só separa quando tudo é valor, porque nomes têm espaço
export function split(kind: Kind, text: string): string[] {
  return text.split(/[,;\n\r\t]+/).flatMap((p) => { const w = p.trim().split(/\s+/); return w.length > 1 && w.every((x) => clean(kind, x) !== null) ? w : [p.trim()]; }).filter(Boolean);
}
// uma linha por item, "valor # comentário"
export function parseItems(kind: Kind, text: string): { items: Item[]; bad: string[] } {
  const items: Item[] = [], bad: string[] = [], seen = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    const at = line.indexOf("#"), c = at < 0 ? "" : line.slice(at + 1).trim().slice(0, 100);
    for (const p of split(kind, at < 0 ? line : line.slice(0, at))) { const v = clean(kind, p); if (v === null) bad.push(p); else if (!seen.has(v)) { seen.add(v); items.push(c ? { v, c } : { v }); } }
  }
  return { items, bad };
}
export const itemsText = (l: List) => l.items.map((i) => (i.c ? `${i.v} # ${i.c}` : i.v)).join("\n");
// Conferência no servidor. Recusa em vez de descartar: item sumido em silêncio mudaria a regra.
export function checkLists(b: unknown): { lists: List[] } {
  const raw = (b as { lists?: unknown })?.lists ?? []; const seen = new Set<string>();
  if (!Array.isArray(raw) || raw.length > 200) throw new Error("bad lists");
  return { lists: raw.map((l: Partial<List>) => {
    if (typeof l?.name !== "string" || !LIST_NAME.test(l.name) || seen.has(l.name) || !["ip", "port", "mac"].includes(l.kind as string) || !Array.isArray(l.items) || l.items.length > MAX_ITEMS) throw new Error("bad list");
    seen.add(l.name); const kind = l.kind as Kind;
    return { name: l.name, kind, about: String(l.about ?? "").slice(0, 200), items: l.items.map((i) => { const v = clean(kind, String(i?.v ?? "")); if (v === null) throw new Error("bad item"); return i.c ? { v, c: String(i.c).slice(0, 100) } : { v }; }) };
  }) };
}
export async function loadLists(): Promise<List[]> {
  const r = await fetch("/intel/settings/lists", { cache: "no-store" }); if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return ((await r.json()) as { lists: List[] }).lists;
}

// ---- como os itens vão para o backend, que só aceita um valor por campo (ver fix/ruleextra.py)
// marcador de 240.0.0.0/4 que ocupa o campo de endereço quando os itens de verdade vão nas condições extras
export const hole = () => { const b = crypto.getRandomValues(new Uint8Array(3)); return `240.${b[0]}.${b[1]}.${b[2]}`; };
export const oneNet = (t: string[]) => t.length === 1 && !t[0].startsWith("@") && (isV4(t[0]) || clean("ip", t[0]) === null);
export const plainPorts = (t: string[]) => t.every((v) => clean("port", v) !== null) || (t.length === 1 && !t[0].startsWith("@"));

// ---- conteúdo de um item de regra: ele mesmo, um objeto do cadastro ou uma @lista. null = não existe.
type Addr = { name: string; address_type: string; value: string }; type Svc = { name: string; dst_port: string | null };
export type Book = { addr: Addr[]; svc: Svc[]; lists: List[] };
export function resolve(tok: string, kind: Kind, b: Book): string[] | null {
  if (tok.startsWith("@")) { const l = b.lists.find((x) => x.name === tok.slice(1) && x.kind === kind); return l?.items.length ? l.items.map((i) => i.v) : null; }
  const o = kind === "ip" ? b.addr.find((x) => x.address_type !== "port" && x.name === tok)?.value : kind === "port" ? b.addr.find((x) => x.address_type === "port" && x.name === tok)?.value ?? b.svc.find((x) => x.name === tok && x.dst_port?.trim())?.dst_port : undefined;
  return (o ?? tok).split(",").map((x) => x.trim());
}
const FIELDS: ["src" | "dst" | "sport" | "dport" | "mac", Kind][] = [["src", "ip"], ["dst", "ip"], ["sport", "port"], ["dport", "port"], ["mac", "mac"]];
// mesma conta do ruleextra.mark: mudar uma lista usada numa regra ativa é uma alteração a aplicar
export const usedContent = (x: Extra, b: Book) => FIELDS.filter(([k]) => x[k]).map(([k, kind]) => `\n${k}=${x[k]!.map((t) => resolve(t, kind, b)?.join(",") ?? "?").join(",")}`).join("");
export const usesList = (x: Extra, name: string) => FIELDS.some(([k]) => x[k]?.includes(`@${name}`));
