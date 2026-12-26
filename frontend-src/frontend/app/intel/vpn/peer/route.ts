import { NextRequest, NextResponse } from "next/server";
import { execFile } from "child_process";
import { generateKeyPairSync, randomBytes } from "crypto";
import { isIPv4 } from "net";
import { NAME } from "@/lib/vpn";
import { readVpn } from "@/lib/vpn-server";
import { readSettings, readStateFile, withSettingsLock, writeSettings } from "@/lib/settings-server";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const b64 = (u: string) => Buffer.from(u, "base64url").toString("base64");
const cleanLine = (v: string) => v.replace(/[\r\n]+/g, "").trim();
const qr = (text: string) => new Promise<string | null>((ok) => { const p = execFile("/usr/bin/qrencode", ["-t", "SVG", "-m", "2", "-o", "-"], { timeout: 5000 }, (e, out) => ok(e ? null : String(out).replace(/^[\s\S]*?(<svg)/, "$1"))); p.stdin?.end(text); });
const toInt = (ip: string) => ip.split(".").reduce((a, b) => a * 256 + Number(b), 0);
const toIp = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");

// Novo cliente WireGuard, ou arquivo novo (renew) para um existente, com chaves novas: o anterior para de valer.
// A chave privada é criada aqui, devolvida uma única vez e nunca gravada.
export async function POST(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as { name?: string; renew?: boolean } | null;
  const name = (b?.name ?? "").trim(), renew = b?.renew === true;
  if (!NAME.test(name)) return NextResponse.json({ error: "Invalid name: use letters, numbers, dot, dash or underscore." }, { status: 400 });
  try {
    const result = await withSettingsLock("vpn", async () => {
      const v = await readVpn(), w = v.wireguard;
      const old = w.peers.find((p) => p.name.toLowerCase() === name.toLowerCase());
      if (renew && old?.type !== "client") return { status: 404 as const, body: { error: "Client not found." } };
      if (!renew && old) return { status: 409 as const, body: { error: "This name is already in use." } };
      const info = await readStateFile<{ wg_pubkey?: string; lan?: string[] }>("vpn", {});
      if (!info.wg_pubkey) return { status: 409 as const, body: { error: "Turn on WireGuard and save before creating clients." } };
      const [net = "", lenStr = ""] = w.network.split("/");
      const len = Number(lenStr);
      if (!isIPv4(net) || !Number.isInteger(len) || len < 8 || len > 30) {
        return { status: 400 as const, body: { error: "Invalid WireGuard network CIDR." } };
      }
      const size = 2 ** (32 - len), base = Math.floor(toInt(net) / size) * size;
      const used = new Set(w.peers.map((p) => p.ip)); let ip = renew && old ? old.ip : "";
      for (let i = 2; !ip && i < size - 1; i++) if (!used.has(toIp(base + i))) ip = toIp(base + i);
      if (!ip) return { status: 409 as const, body: { error: "The VPN network has no free address." } };
      const jwk = generateKeyPairSync("x25519").privateKey.export({ format: "jwk" }) as { d: string; x: string };
      const psk = randomBytes(32).toString("base64");
      if (renew && old) Object.assign(old, { pubkey: b64(jwk.x), psk });
      else w.peers.push({ name, type: "client", pubkey: b64(jwk.x), psk, ip, networks: [], endpoint: "", enabled: true });
      const dns = await readSettings<{ serve?: boolean; internal_servers?: string[] }>("dns", {});
      const listen = process.argv.includes("-H") ? process.argv[process.argv.indexOf("-H") + 1] : "";
      const servers = (dns.serve && listen ? [listen] : dns.internal_servers ?? []).map((x) => cleanLine(String(x))).filter(Boolean);
      const allowed = w.allow_internet ? "0.0.0.0/0" : [w.network, ...(w.allow_lan ? info.lan ?? [] : [])].map((x) => cleanLine(String(x))).filter(Boolean).join(", ");
      const ep = cleanLine(w.endpoint || listen || "INFORME-O-ENDERECO");
      const conf = `[Interface]\nPrivateKey = ${b64(jwk.d)}\nAddress = ${ip}/32\n${servers.length ? `DNS = ${servers.join(", ")}\n` : ""}\n[Peer]\nPublicKey = ${cleanLine(info.wg_pubkey)}\nPresharedKey = ${psk}\nEndpoint = ${ep}:${w.port}\nAllowedIPs = ${allowed}\nPersistentKeepalive = 25\n`;
      await writeSettings("vpn", v);
      return { status: 200 as const, body: { name: old?.name ?? name, ip, conf, qr: await qr(conf) } };
    });
    if (result.status === 200) await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `${renew ? "vpn-peer-renew" : "vpn-peer"} ${name}` });
    return NextResponse.json(result.body, { status: result.status, headers: { "Cache-Control": "no-store" } });
  } catch { return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 }); }
}
