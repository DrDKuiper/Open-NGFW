import { NextRequest, NextResponse } from "next/server";
import { execFile } from "child_process";
import { randomBytes } from "crypto";
import { promises as fs } from "fs";
import os from "os";
import path from "path";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";
import { withSettingsLock } from "@/lib/settings-server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Placas de rede que o sistema tem AGORA (lidas de /sys e /proc), com ou sem endereço e cadastro. Só leitura.
const read = (p: string) => fs.readFile(p, "utf8").then((s) => s.trim()).catch(() => "");
const link = (p: string) => fs.readlink(p).then((s) => s.split("/").pop() || "").catch(() => "");
const virt = () => new Promise<string>((ok) => execFile("/usr/bin/systemd-detect-virt", [], { timeout: 3000 }, (_e, out) => ok(String(out || "").trim() || "none")));
const STATE = process.env.GK_FIX_STATE || "/var/lib/gk-ngfw-fix";
const SETTINGS = path.join(STATE, "settings", "interfaces.json");
const json = async (p: string) => { try { return JSON.parse(await fs.readFile(p, "utf8")); } catch { return null; } };
const v6 = (hex: string) => (hex.match(/.{4}/g) ?? []).map((g) => g.replace(/^0{1,3}/, "")).join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
// drivers de placa apresentada pelo hipervisor
const PARAVIRTUAL = ["vif", "xen_netfront", "virtio_net", "vmxnet3", "hv_netvsc", "e1000_virt"];
const isVpn = (n: string) => n.startsWith("gk-wg") || n.startsWith("gk-ovpn") || n.startsWith("tailscale");
const le = (hex: string) => [6, 4, 2, 0].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(".");

export async function GET() {
  const routes6 = (await read("/proc/net/ipv6_route")).split("\n").map((l) => l.split(/\s+/))
    .filter((p) => /^0{32}$/.test(p[0] ?? "") && p[1] === "00" && !/^0{32}$/.test(p[4] ?? "") && p[9] !== "lo");
  const defaults6 = new Map(routes6.map((p) => [p[9], v6(p[4])]));
  // gerência = placa com o IP em que o painel atende (mesma regra do net.py)
  const units = (await read("/etc/systemd/system/ngfw-frontend.service.d/gk-listen.conf")) || (await read("/etc/systemd/system/ngfw-frontend.service"));
  const listen = units.match(/^ExecStart=.* -H (\S+)(?:\s|$)/m)?.[1] ?? "";
  const saved = (await json(SETTINGS))?.ifaces ?? {};
  const pending = await json(path.join(STATE, "net-pending.json"));
  const [names, hypervisor, routes, vendor, product] = await Promise.all([
    fs.readdir("/sys/class/net"), virt(), read("/proc/net/route"), read("/sys/class/dmi/id/sys_vendor"), read("/sys/class/dmi/id/product_name"),
  ]);
  const defaults = new Map(routes.split("\n").slice(1).map((l) => l.split(/\s+/)).filter((p) => p[1] === "00000000" && p[2] !== "00000000" && (parseInt(p[3] || "0", 16) & 2) !== 0).map((p) => [p[0], le(p[2])]));
  const addrs = os.networkInterfaces();
  const interfaces = await Promise.all(names.filter((n) => n !== "lo" && !n.startsWith("veth")).sort().map(async (name) => {
    const d = `/sys/class/net/${name}`;
    const [mac, mtu, state, carrier, speed, driver, rx, tx, st, hasDevice] = await Promise.all([
      read(`${d}/address`), read(`${d}/mtu`), read(`${d}/operstate`), read(`${d}/carrier`), read(`${d}/speed`), link(`${d}/device/driver`),
      read(`${d}/statistics/rx_bytes`), read(`${d}/statistics/tx_bytes`), Promise.all(["rx_errors", "tx_errors", "rx_dropped", "tx_dropped", "rx_packets", "tx_packets"].map((k) => read(`${d}/statistics/${k}`).then(Number))), fs.access(`${d}/device`).then(() => true, () => false),
    ]);
    const vpn = isVpn(name);
    const kind = vpn ? "vpn" : !hasDevice ? "software" : PARAVIRTUAL.includes(driver) ? "virtual" : "physical";
    const resolvedDriver = vpn ? (name.startsWith("gk-wg") ? "wireguard" : name.startsWith("gk-ovpn") ? "openvpn" : "tailscale") : driver || null;
    const list = addrs[name] ?? [];
    return {
      name, mac, mtu: Number(mtu) || null, up: vpn ? state === "up" || (state === "unknown" && carrier === "1") : state === "up", carrier: carrier === "1", speed: Number(speed) > 0 ? Number(speed) : null,
      driver: resolvedDriver, kind, rx: Number(rx) || 0, tx: Number(tx) || 0, errors: st[0] + st[1], dropped: st[2] + st[3], rx_packets: st[4], tx_packets: st[5],
      ipv4: list.filter((a) => a.family === "IPv4").map((a) => a.cidr).filter(Boolean),
      ipv6: list.filter((a) => a.family === "IPv6").map((a) => a.cidr).filter(Boolean),
      gateway: defaults.get(name) ?? null, gateway6: defaults6.get(name) ?? null, management: list.some((a) => a.address === listen), saved: saved[name] ?? null,
    };
  }));
  const routing = (await read("/proc/sys/net/ipv4/ip_forward")) === "1";
  return NextResponse.json({ hypervisor, routing, machine: [vendor, product].filter(Boolean).join(" "), interfaces, pending }, { headers: { "Cache-Control": "no-store" } });
}

// Grava o que o usuário quer para uma placa. Quem valida de verdade e aplica é o gk-ngfw-fix (net.py).
const FIELDS = ["mode", "address", "gateway", "dns"] as const;
const familyCfg = (v: unknown) => {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (!["static", "dhcp", "off", "auto"].includes(String(o.mode))) return null;
  return Object.fromEntries(FIELDS.map((k) => [k, typeof o[k] === "string" ? (o[k] as string).trim().slice(0, 200) : ""]));
};
const mbps = (v: unknown) => (typeof v === "number" && v > 0 && v <= 1_000_000 ? Math.round(v) : null);

export async function PUT(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  const name = typeof b?.name === "string" ? b.name : "";
  if (!b || !/^[A-Za-z0-9_.-]{1,15}$/.test(name) || !(await fs.readdir("/sys/class/net")).includes(name)) {
    return NextResponse.json({ error: "unknown interface" }, { status: 400 });
  }
  try {
    await withSettingsLock("interfaces", async () => {
      const all = (await json(SETTINGS))?.ifaces ?? {};
      const vpn = isVpn(name);
      all[name] = { ipv4: vpn ? null : familyCfg(b.ipv4), ipv6: vpn ? null : familyCfg(b.ipv6), bandwidth_down: mbps(b.bandwidth_down), bandwidth_up: mbps(b.bandwidth_up) };
      const tmp = `${SETTINGS}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
      await fs.writeFile(tmp, JSON.stringify({ ifaces: all }), { mode: 0o640 });
      try { await fs.rename(tmp, SETTINGS); } catch (e) { await fs.unlink(tmp).catch(() => undefined); throw e; }
    });
  } catch {
    return NextResponse.json({ error: "could not save: is gk-ngfw-fix installed?" }, { status: 503 });
  }
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `interface ${name}` });
  return NextResponse.json({ saved: name });
}
