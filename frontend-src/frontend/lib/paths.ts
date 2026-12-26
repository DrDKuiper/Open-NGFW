import type { Path } from "@/lib/logs-db";

// Dias de observação antes de "inédito" querer dizer alguma coisa (mesmo número no fix/notify.py).
export const LEARN_DAYS = 14;
export const NEW_MS = 24 * 3600_000, IDLE_MS = 30 * 24 * 3600_000;
// portas que administram ou expõem dados: caminho novo nelas merece olhar primeiro
export const SENSITIVE = new Set([21, 22, 23, 135, 139, 389, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8291, 8728, 9200, 27017]);
// "internet" numa regra é tudo menos as redes privadas; em branco liberaria também as redes internas
export const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
export const isHost = (s: string) => s !== "internet" && !s.includes("/");
export const pathKey = (p: Pick<Path, "a" | "b" | "port" | "proto">) => `${p.a}|${p.b}|${p.port}|${p.proto}`;

export type Draft = { a: string; b: string; proto: "TCP" | "UDP"; ports: number[] };
// Um rascunho por par e protocolo, com todas as portas usadas. Porta 0 (altas para a internet) não vira regra.
export function drafts(list: Path[]): Draft[] {
  const by = new Map<string, Draft>();
  for (const p of list) {
    if (!p.port || (p.proto !== "TCP" && p.proto !== "UDP")) continue;
    const k = `${p.a}|${p.b}|${p.proto}`, d = by.get(k) ?? { a: p.a, b: p.b, proto: p.proto as Draft["proto"], ports: [] };
    d.ports.push(p.port); by.set(k, d);
  }
  return Array.from(by.values()).map((d) => ({ ...d, ports: d.ports.sort((x, y) => x - y) }));
}
