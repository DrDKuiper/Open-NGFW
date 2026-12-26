import { NextRequest, NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";
import { STATE, readSettings, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { checkRestore, isComplete } from "@/lib/backup-check";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Backup/Restauração completo do GateKeeper NGFW:
// - backend (/api/system/config-backup)
// - regras completas (/api/rules, preservando todos os campos inclusive schedule/gk1:)
// - NAT completo (/api/nat)
// - configurações GateKeeper em settings/*.json (zonas, listas, VPN, DNS, AV, GeoIP, CrowdSec, interfaces, contadores)
const SETTINGS_NAMES = ["zones", "lists", "vpn", "dns", "av", "geo", "crowdsec", "quarantine", "webhooks", "antidoh", "qos", "sdwan", "interfaces", "counters"] as const;
const BACKEND = (process.env.OPEN_NGFW_BACKEND_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");

const apiFetch = (p: string, init?: RequestInit) =>
  fetch(`${BACKEND}/api${p}`, {
    ...init,
    cache: "no-store",
    headers: {
      Authorization: `Bearer ${process.env.OPEN_NGFW_API_TOKEN || ""}`,
      ...(init?.headers ?? {}),
    },
    signal: AbortSignal.timeout(30_000),
  });

// Tudo o que está gravado agora; null se o backend não responder.
async function currentBundle(): Promise<Record<string, unknown> | null> {
  const [bRes, rRes, nRes] = await Promise.all([apiFetch("/system/config-backup"), apiFetch("/rules"), apiFetch("/nat")]);
  if (!bRes.ok) return null;
  const base = (await bRes.json()) as Record<string, unknown>;
  const gk_settings: Record<string, unknown> = {};
  for (const name of SETTINGS_NAMES) {
    const exists = await fs.access(path.join(STATE, "settings", `${name}.json`)).then(() => true, () => false);
    if (exists) {
      const val = await readSettings<unknown>(name, null);
      if (val !== null) gk_settings[name] = val;
    }
  }
  return {
    ...base,
    format: "gk-ngfw-backup-v2",
    firewall_rules: rRes.ok ? await rRes.json() : base.firewall_rules ?? [],
    nat_rules: nRes.ok ? await nRes.json() : base.nat_rules ?? [],
    gk_settings,
  };
}

export async function GET(req: NextRequest) {
  if (!process.env.OPEN_NGFW_API_TOKEN) return NextResponse.json({ error: "OPEN_NGFW_API_TOKEN missing" }, { status: 503 });
  try {
    const bundle = await currentBundle();
    if (!bundle) return NextResponse.json({ error: "backend backup failed" }, { status: 502 });
    await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: "backup-export" });
    return NextResponse.json(bundle, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "backup failed" }, { status: 502 });
  }
}

export async function POST(req: NextRequest) {
  const token = process.env.OPEN_NGFW_API_TOKEN || "";
  if (!token) return NextResponse.json({ error: "OPEN_NGFW_API_TOKEN missing" }, { status: 503 });
  const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!body || !["gk-ngfw-backup-v2", "open-ngfw-config-v1"].includes(String(body.format ?? ""))) {
    return NextResponse.json({ error: "Formato de backup inválido." }, { status: 400 });
  }
  const summary: Record<string, unknown> = {};
  try {
    const r = await apiFetch("/system/config-restore", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...body, format: "open-ngfw-config-v1" }),
    });
    if (!r.ok) {
      return NextResponse.json({ error: "Falha ao restaurar configuração do backend." }, { status: r.status });
    }
    summary.backend = await r.json().catch(() => ({ ok: true }));

    // Restaura regras completas (inclui campos omitidos pelo restore legado do Rust, como schedule/gk1:)
    if (body.format === "gk-ngfw-backup-v2" && Array.isArray(body.firewall_rules)) {
      const curRes = await apiFetch("/rules");
      if (curRes.ok) {
        const cur = (await curRes.json()) as { id: string }[];
        let restored = 0;
        if (cur.length === 0) {
          for (const rule of body.firewall_rules) {
            if (!rule || typeof rule !== "object") continue;
            const cr = await apiFetch("/rules", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(rule),
            });
            if (cr.ok) restored++;
          }
          summary.firewall_rules_restored = restored;
        } else {
          summary.firewall_rules_restored = `mantidas (${cur.length} existentes)`;
        }
      }
    }

    // Restaura settings/*.json do GateKeeper
    if (body.gk_settings && typeof body.gk_settings === "object" && !Array.isArray(body.gk_settings)) {
      const src = body.gk_settings as Record<string, unknown>;
      const done: string[] = [];
      for (const name of SETTINGS_NAMES) {
        if (!(name in src) || src[name] === null || typeof src[name] !== "object") continue;
        await withSettingsLock(name, () => writeSettings(name, src[name]));
        done.push(name);
      }
      summary.gk_settings = done;
    }

    // relê o que ficou gravado: é isso, e não a resposta do backend, que diz o que voltou
    const now = await currentBundle().catch(() => null);
    const check = now ? checkRestore(body, now) : null;
    const complete = check !== null && isComplete(check);
    await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: complete ? "backup-restore" : "backup-restore (parcial)" });
    return NextResponse.json({ ...summary, check, complete });
  } catch {
    return NextResponse.json({ error: "Falha durante a restauração." }, { status: 500 });
  }
}
