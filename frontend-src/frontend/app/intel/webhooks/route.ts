import { NextRequest, NextResponse } from "next/server";
import { randomBytes } from "crypto";
import { readSettings, readStateFile, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const KINDS = ["slack", "teams", "discord", "telegram", "generic"] as const;
type Kind = (typeof KINDS)[number];
type Target = { id: string; name: string; kind: Kind; url: string; chat_id?: string; secret?: string; has_secret?: boolean; enabled: boolean };
type Triggers = { ips_critical: boolean; ips_high: boolean; quarantine: boolean; ndr_high: boolean; wan_link: boolean; new_path: boolean };
type WebhooksCfg = { enabled: boolean; cooldown_min: number; triggers: Triggers; targets: Target[] };

const DEFAULT_TRIGGERS: Triggers = { ips_critical: true, ips_high: false, quarantine: true, ndr_high: false, wan_link: true, new_path: true };
const DEFAULTS: WebhooksCfg = { enabled: false, cooldown_min: 15, triggers: DEFAULT_TRIGGERS, targets: [] };

// No Telegram a URL leva o token do robô: ele sai como *** e volta do que já estava salvo
const TOKEN = /(\/bot)[^/]+(?=\/)/;
const mask = (cfg: WebhooksCfg) => ({
  ...cfg,
  targets: cfg.targets.map(({ secret, ...rest }) => ({ ...rest, url: rest.kind === "telegram" ? rest.url.replace(TOKEN, "$1***") : rest.url, has_secret: !!secret, secret: "" })),
});

export async function GET() {
  const [raw, state] = await Promise.all([
    readSettings<Partial<WebhooksCfg>>("webhooks", {}),
    readStateFile<{ enabled?: boolean; targets?: number; history?: unknown[]; at?: string | null }>("notify", { history: [] }),
  ]);
  const cfg: WebhooksCfg = {
    enabled: raw.enabled === true,
    cooldown_min: Math.min(1440, Math.max(1, Number(raw.cooldown_min) || 15)),
    triggers: { ...DEFAULT_TRIGGERS, ...(raw.triggers ?? {}) },
    targets: Array.isArray(raw.targets) ? raw.targets : [],
  };
  return NextResponse.json({ settings: mask(cfg), state }, { headers: { "Cache-Control": "no-store" } });
}

export async function PUT(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!b || typeof b !== "object") return NextResponse.json({ error: "bad request" }, { status: 400 });
  const tr = (b.triggers && typeof b.triggers === "object" ? b.triggers : {}) as Record<string, unknown>;
  const incoming = (Array.isArray(b.targets) ? b.targets : []).slice(0, 20);

  try {
    const saved = await withSettingsLock("webhooks", async () => {
      const old = await readSettings<Partial<WebhooksCfg>>("webhooks", {});
      const oldById = new Map((old.targets ?? []).map((t) => [t.id, t]));
      const targets: Target[] = [];
      for (const item of incoming) {
        if (!item || typeof item !== "object") continue;
        const o = item as Record<string, unknown>;
        const id = /^[a-z0-9_-]{4,32}$/.test(String(o.id ?? "")) ? String(o.id) : randomBytes(6).toString("hex");
        const name = String(o.name ?? "").trim().slice(0, 60);
        const kind = KINDS.includes(String(o.kind) as Kind) ? (String(o.kind) as Kind) : "generic";
        const prev = oldById.get(id);
        let url = String(o.url ?? "").trim().slice(0, 1000);
        if (prev && kind === prev.kind && kind === "telegram" && url === prev.url.replace(TOKEN, "$1***")) url = prev.url;
        if (!name || !/^https?:\/\//i.test(url)) continue;
        const newSecret = typeof o.secret === "string" && o.secret.trim() ? o.secret.trim().slice(0, 200) : undefined;
        const secret = newSecret ?? (o.clear_secret === true ? undefined : prev?.secret);
        targets.push({
          id, name, kind, url,
          chat_id: String(o.chat_id ?? "").trim().slice(0, 80) || undefined,
          secret,
          enabled: o.enabled !== false,
        });
      }
      const next: WebhooksCfg = {
        enabled: b.enabled === true,
        cooldown_min: Math.min(1440, Math.max(1, Math.round(Number(b.cooldown_min)) || 15)),
        triggers: {
          ips_critical: tr.ips_critical !== false,
          ips_high: tr.ips_high === true,
          quarantine: tr.quarantine !== false,
          ndr_high: tr.ndr_high === true,
          wan_link: tr.wan_link !== false,
          new_path: tr.new_path !== false,
        },
        targets,
      };
      await writeSettings("webhooks", next);
      return next;
    });
    await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `webhooks (${saved.targets.length} destinos)` });
    return NextResponse.json(mask(saved));
  } catch {
    return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 });
  }
}
