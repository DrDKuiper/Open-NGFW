import { NextRequest, NextResponse } from "next/server";
import { createHmac } from "crypto";
import { promises as dns } from "dns";
import net from "net";
import os from "os";
import { readSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type Target = { id: string; name: string; kind: string; url: string; chat_id?: string; secret?: string; enabled: boolean };

function isPrivateV4(ip: string) {
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}
function isBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 127 || a === 0 || (a === 169 && b === 254) || a >= 224;
  }
  const low = ip.toLowerCase();
  return low === "::1" || low === "::" || low.startsWith("fe80:") || low.startsWith("ff") || /^::ffff:(127|0|169\.254)\./.test(low) || /^::ffff:7f/.test(low);
}

async function checkUrl(rawUrl: string): Promise<string | null> {
  let u: URL;
  try { u = new URL(rawUrl); } catch { return "URL inválida."; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "Use https:// (ou http:// apenas na LAN privada).";
  const host = u.hostname.replace(/^\[|\]$/g, "");
  let addrs: string[] = [];
  if (net.isIP(host)) addrs = [host];
  else {
    try { addrs = (await dns.lookup(host, { all: true })).map((a) => a.address); }
    catch { return "Não foi possível resolver o endereço do webhook."; }
  }
  if (!addrs.length) return "Host sem IP válido.";
  for (const ip of addrs) {
    if (isBlockedIp(ip)) return "Endereço bloqueado (loopback, link-local ou multicast).";
    if (u.protocol === "http:" && !(net.isIPv4(ip) && isPrivateV4(ip))) return "HTTP sem TLS só é permitido para IPs privados (RFC1918).";
  }
  return null;
}

export async function POST(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as { id?: unknown } | null;
  const id = String(b?.id ?? "");
  const cfg = await readSettings<{ targets?: Target[] }>("webhooks", {});
  const target = (cfg.targets ?? []).find((t) => t.id === id);
  if (!target) return NextResponse.json({ ok: false, error: "Salve o destino antes de testar." }, { status: 404 });

  const err = await checkUrl(target.url);
  if (err) return NextResponse.json({ ok: false, error: err }, { status: 400 });

  const title = "Teste de notificação — GateKeeper NGFW";
  const detail = `Origem: ${os.hostname()} · Canal: ${target.name}`;
  const payload =
    target.kind === "slack" ? { text: `*${title}*\n${detail}` } :
    target.kind === "discord" ? { content: `**${title}**\n${detail}` } :
    target.kind === "teams" ? { "@type": "MessageCard", "@context": "http://schema.org/extensions", summary: title, themeColor: "2563EB", title, text: detail } :
    target.kind === "telegram" ? { chat_id: target.chat_id ?? "", text: `<b>${title}</b>\n${detail}`, parse_mode: "HTML" } :
    { gateway: os.hostname(), event: "test", severity: "info", title, detail, at: new Date().toISOString() };

  const body = JSON.stringify(payload);
  const headers: Record<string, string> = { "Content-Type": "application/json; charset=utf-8", "User-Agent": "GateKeeper-NGFW/1" };
  if (target.kind === "generic" && target.secret) {
    headers["X-GateKeeper-Signature"] = `sha256=${createHmac("sha256", target.secret).update(body).digest("hex")}`;
  }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `webhook-test ${target.name}` });
  try {
    const r = await fetch(target.url, { method: "POST", headers, body, redirect: "error", signal: AbortSignal.timeout(8000) });
    return NextResponse.json({ ok: r.ok, status: r.status, error: r.ok ? "" : `HTTP ${r.status}` });
  } catch (e) {
    return NextResponse.json({ ok: false, status: 0, error: e instanceof Error ? e.message.slice(0, 120) : "falha no envio" });
  }
}
