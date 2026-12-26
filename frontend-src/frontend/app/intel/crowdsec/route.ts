import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";
import { STATE, readSettings } from "@/lib/settings-server";
import { enrich, validIp } from "@/lib/intel-server";
import { inSpec } from "@/lib/policy";
import { Knock, knocks } from "@/lib/logs-db";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Lista completa do que está barrado (crowdsec.py status, 1 por minuto). Só é relida quando muda.
const LIST = process.env.GK_CROWDSEC_LIST || "/run/gk-ngfw-crowdsec-ips.txt";
let cache = { at: 0, ips: new Set<string>(), nets: [] as string[] };
async function listed() {
  try {
    const at = (await fs.stat(LIST)).mtimeMs;
    if (at !== cache.at) { const l = (await fs.readFile(LIST, "utf8")).split("\n").filter(Boolean); cache = { at, ips: new Set(l.filter((x) => !x.includes("/"))), nets: l.filter((x) => x.includes("/")) }; }
    return cache;
  } catch { return { at: 0, ips: new Set<string>(), nets: [] as string[] }; }
}
// quem decide sobre este endereço agora, na mesma ordem do nftables: exceção, bloqueio manual, lista
type Verdict = "except" | "manual" | "listed" | null;
const any = (ip: string, l: string[]) => l.some((n) => inSpec(ip, n));
const isPrivV4 = (ip: string) => /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip);

export async function GET(req: NextRequest) {
  const locale = req.nextUrl.searchParams.get("locale") ?? undefined, ip = req.nextUrl.searchParams.get("ip");
  if (ip !== null && (!validIp(ip) || ip.includes(":"))) return NextResponse.json({ error: "Enter a valid IPv4 address." }, { status: 400 });
  const [state, cfg, list] = await Promise.all([
    fs.readFile(path.join(STATE, "crowdsec.json"), "utf8").then((x) => JSON.parse(x)).catch(() => null),
    readSettings<{ except?: string[]; bans?: string[] }>("crowdsec", {}), listed(),
  ]);
  const on = !!state?.bouncer;
  const verdict = (a: string): Verdict => (!on || isPrivV4(a) ? null : any(a, cfg.except ?? []) ? "except" : any(a, cfg.bans ?? []) ? "manual" : list.ips.has(a) || any(a, list.nets) ? "listed" : null);
  let seen: Knock[] | null = null;
  try { seen = await knocks(7); } catch { /* banco de logs fora: a tela avisa */ }
  if (ip !== null) seen = seen?.filter((k) => k.src === ip) ?? null;
  const who = await enrich(ip !== null ? [ip] : (seen ?? []).map((k) => k.src), { locale });
  const full = (k: Knock) => ({ ...k, cc: who[k.src]?.cc ?? null, org: who[k.src]?.org ?? null, verdict: verdict(k.src) });
  const body = ip !== null ? full(seen?.[0] ?? { src: ip, inn: 0, cut: 0, ids: 0, first: 0, last: 0, ports: [], rules: [] }) : { state, sources: seen?.map(full) ?? null };
  return NextResponse.json(body, { headers: { "Cache-Control": "no-store" } });
}
