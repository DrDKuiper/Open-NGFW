import { NextResponse } from "next/server";
import { createHash } from "crypto";
import { promises as fs } from "fs";
import path from "path";
import { Book, usedContent } from "@/lib/lists";
import { readExtra } from "@/lib/rule-extra";
import { readSettings } from "@/lib/settings-server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Estado das regras no kernel (gravado pelo firewall.py) comparado com o que está cadastrado agora.
const STATE = process.env.GK_FIX_STATE || "/var/lib/gk-ngfw-fix";

export async function GET() {
  const file = await fs.readFile(path.join(STATE, "firewall.json"), "utf8").then((s) => JSON.parse(s)).catch(() => ({ active: null, pending: null }));
  const routing = (await fs.readFile("/proc/sys/net/ipv4/ip_forward", "utf8").catch(() => "0")).trim() === "1";
  let current: string | null = null;
  try {
    const base = process.env.OPEN_NGFW_BACKEND_URL || "http://127.0.0.1:3000";
    const opt = { cache: "no-store" as const, headers: { Authorization: `Bearer ${process.env.OPEN_NGFW_API_TOKEN}` }, signal: AbortSignal.timeout(8000) };
    const [r, i, l, ao, so, no] = await Promise.all([fetch(`${base}/api/firewall/export-ruleset?backend=nftables`, opt), fetch(`${base}/api/network/interfaces`, opt), fetch(`${base}/api/rules`, opt), fetch(`${base}/api/firewall/address-objects`, opt), fetch(`${base}/api/firewall/service-objects`, opt), fetch(`${base}/api/nat`, opt)]);
    // mesma conta do firewall.py: o conteúdo das listas muda sozinho e não conta como alteração
    // e as placas das zonas citadas entram: mover uma placa de zona muda a quem a regra vale (zone_map e fingerprint)
    if (r.ok && i.ok && l.ok && ao.ok && so.ok && no.ok) {
      const raw = ((await r.json()) as { ruleset: string }).ruleset; const regs = (await i.json()) as { name: string; role: string | null }[];
      const zones: Record<string, string[]> = {};
      for (const x of regs) if (x.role && /^[A-Z][A-Z0-9_-]{0,14}$/.test(x.role) && !regs.some((y) => y.name === x.role) && /^[A-Za-z0-9_.:-]{1,15}$/.test(x.name)) (zones[x.role] ??= []).push(x.name);
      const used = Object.keys(zones).sort().filter((z) => raw.includes(`ifname "${z}"`)).map((z) => `\n${z}=${zones[z].sort().join(",")}`).join("");
      // modo IPS: as placas inspecionadas também contam (ids.scope no firewall.py)
      let ips = "";
      if (/\bqueue num \d+/.test(raw)) {
        const o = await fetch(`${base}/api/ips/overview`, opt); if (!o.ok) throw new Error("ips");
        const rawSpecs = ((await o.json()) as { settings?: { monitored_interfaces?: string[] | null } }).settings?.monitored_interfaces;
        const specs = Array.isArray(rawSpecs) ? rawSpecs : [];
        const nics = (await fs.readdir("/sys/class/net")).filter((n) => n !== "lo" && /^[A-Za-z0-9_.:-]{1,15}$/.test(n));
        ips = "\nips=" + nics.filter((n) => specs.some((s) => s === n || (!nics.includes(s) && (zones[s] ?? []).includes(n)))).sort().join(",");
      }
      // condições avançadas não aparecem no conjunto exportado (ruleextra.mark)
      const book = { addr: await ao.json(), svc: await so.json(), lists: (await readSettings<{ lists?: Book["lists"] }>("lists", {})).lists ?? [] } as Book;
      const extra = ((await l.json()) as { id: string; enabled: boolean; schedule: string | null }[]).filter((x) => x.enabled && x.schedule?.startsWith("gk1:")).sort((a, b) => Number(a.id) - Number(b.id)).map((x) => `\n${x.id}=${x.schedule}${usedContent(readExtra(x), book)}`).join("");
      const natExtra = ((await no.json()) as { id: string; enabled: boolean; category: string | null }[]).filter((x) => x.enabled && x.category?.startsWith("gk1:")).sort((a, b) => (a.id < b.id ? -1 : 1)).map((x) => `\nn${x.id}=${x.category}${usedContent(readExtra({ schedule: x.category }), book)}`).join("");
      current = createHash("sha256").update(raw.replace(/elements = \{[\s\S]*?\}/g, "") + used + ips + extra + natExtra).digest("hex").slice(0, 16);
    }
  } catch { /* backend fora: não dá para comparar */ }
  const inUse = file.pending?.fingerprint ?? file.active?.fingerprint ?? null;
  return NextResponse.json({ applied: !!file.active && routing, routing, at: file.active?.at ?? null, pending: file.pending ? { deadline: file.pending.deadline } : null, changed: !!inUse && !!current && inUse !== current }, { headers: { "Cache-Control": "no-store" } });
}
