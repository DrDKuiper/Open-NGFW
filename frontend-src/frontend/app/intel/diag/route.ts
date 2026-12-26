import { NextRequest, NextResponse } from "next/server";
import { ChildProcess, spawn } from "child_process";
import { promises as dns } from "dns";
import http from "http";
import https from "https";
import net from "net";
import os from "os";
import type { TLSSocket } from "tls";
import { Msg, RECORDS, Tool, parsePorts } from "@/lib/diag";
import { clientAddr, panelLog, sessionUser } from "@/lib/panel-log";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Testes de rede a partir do gateway. Só programas fixos, sem shell e com cada argumento conferido; nada roda como root.
// A resposta é um fluxo de linhas JSON (lib/diag.ts): o resultado aparece enquanto o teste anda.
const MAX = 5, LIMIT_MS = 90_000;
let running = 0;
const NAME = /^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_][A-Za-z0-9_-]{0,62})*\.?$/;
function parseV6Bytes(ip: string): number[] | null {
  const clean = ip.split("%")[0].toLowerCase();
  if (!net.isIPv6(clean)) return null;
  const [left, right = ""] = clean.split("::");
  const hasDbl = clean.includes("::");
  const expandPart = (part: string): number[] => {
    if (!part) return [];
    const out: number[] = [];
    for (const tok of part.split(":")) {
      if (tok.includes(".")) {
        const oct = tok.split(".").map(Number);
        if (oct.length !== 4) return [];
        out.push((oct[0] << 8) | oct[1], (oct[2] << 8) | oct[3]);
      } else {
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };
  const l = expandPart(left), r = hasDbl ? expandPart(right) : [];
  const zeros = hasDbl ? Math.max(0, 8 - l.length - r.length) : 0;
  const groups = [...l, ...Array(zeros).fill(0), ...r];
  if (groups.length !== 8) return null;
  const bytes: number[] = [];
  for (const g of groups) bytes.push((g >> 8) & 255, g & 255);
  return bytes;
}
function isBlockedTarget(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 127 || a === 0 || (a === 169 && b === 254);
  }
  const bytes = parseV6Bytes(ip);
  if (!bytes) return true;
  const isZeroPrefix = (n: number) => bytes.slice(0, n).every((x) => x === 0);
  if (isZeroPrefix(16)) return true; // ::
  if (isZeroPrefix(15) && bytes[15] === 1) return true; // ::1
  if (isZeroPrefix(10) && bytes[10] === 255 && bytes[11] === 255) {
    const v4 = `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
    return isBlockedTarget(v4);
  }
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true; // fe80::/10
  return false;
}
const ownProp = <T,>(obj: Record<string, T>, k: string): T | undefined =>
  Object.prototype.hasOwnProperty.call(obj, k) ? obj[k] : undefined;
const bad = (error: string) => NextResponse.json({ error }, { status: 400 });

export async function POST(req: NextRequest) {
  const b = (await req.json().catch(() => null)) as Record<string, unknown> | null; if (!b) return bad("bad request");
  const tool = String(b.tool) as Tool; const target = String(b.target ?? "").trim();
  const int = (k: string, lo: number, hi: number, d: number) => Math.min(hi, Math.max(lo, Math.round(Number(b[k])) || d));
  if (!["ping", "trace", "dns", "ports", "http", "route"].includes(tool)) return bad("unknown tool");
  if (!net.isIP(target) && !NAME.test(target)) return bad("invalid address");
  const ifaces = os.networkInterfaces();
  const via = String(b.via ?? ""); const nic = via ? ownProp(ifaces, via) : undefined;
  if (via && (!nic || !/^[A-Za-z0-9_.:-]{1,15}$/.test(via))) return bad("invalid interface");
  const ports = tool === "ports" ? parsePorts(String(b.ports ?? "")) : []; if (!ports) return bad("invalid ports");
  const server = String(b.server ?? ""); if (server && !net.isIP(server)) return bad("invalid server");
  const type = String(b.type ?? "A"); if (!RECORDS.includes(type)) return bad("invalid type");
  const from = String(b.from ?? ""), iif = String(b.iif ?? ""); if ((from && !net.isIPv4(from)) || (iif && !ownProp(ifaces, iif))) return bad("invalid source");
  if (running >= MAX) return NextResponse.json({ error: "busy" }, { status: 429 });
  running++; let freed = false; const free = () => { if (!freed) { freed = true; running--; } };
  await panelLog({ event: "action", ip: clientAddr(req.headers), user: await sessionUser(req), detail: `diagnostico ${tool} ${target}` });

  const enc = new TextEncoder(); const ctl = new AbortController(); const kids = new Set<ChildProcess>();
  const timer = setTimeout(() => ctl.abort(), LIMIT_MS);
  const stop = () => { ctl.abort(); kids.forEach((k) => k.kill("SIGKILL")); };
  req.signal.addEventListener("abort", stop, { once: true }); ctl.signal.addEventListener("abort", () => kids.forEach((k) => k.kill("SIGKILL")), { once: true });

  const stream = new ReadableStream({
    cancel: stop,
    async start(c) {
      const send = (m: Msg) => { try { c.enqueue(enc.encode(JSON.stringify(m) + "\n")); } catch { /* navegador saiu */ } };
      const exec = (cmd: string, args: string[], line?: (l: string) => void) => new Promise<string>((ok) => {
        const p = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], env: { PATH: "/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL: "C", NODE_ENV: "production" } }); kids.add(p); let all = "", rest = "";
        const take = (d: Buffer) => { const s = d.toString(); if (all.length < 200_000) all += s; if (!line) return; const parts = (rest + s).split("\n"); rest = parts.pop() ?? ""; parts.forEach(line); };
        p.stdout.on("data", take); p.stderr.on("data", take);
        const end = () => { if (kids.delete(p)) { if (rest && line) line(rest); ok(all); } }; p.on("close", end); p.on("error", end);
      });
      const show = (l: string) => l.trim() && send({ k: "line", text: l });
      try {
        let ip = target;
        if (tool === "dns") {
          const ptr = net.isIP(target); const out = await exec("dig", ["+time=3", "+tries=1", ...(server ? [`@${server}`] : []), ...(ptr ? ["-x", target] : ["-q", target, "-t", type])], show);
          const status = /status: (\w+)/.exec(out)?.[1];
          if (!status) send({ k: "error", code: "timeout" });
          else {
            const ans = /;; ANSWER SECTION:\n([\s\S]*?)\n\n/.exec(out)?.[1].split("\n") ?? [];
            send({ k: "dns", status, ms: Number(/Query time: (\d+)/.exec(out)?.[1] ?? 0), server: /SERVER: ([^#\s]+)/.exec(out)?.[1] ?? server, answers: ans.map((l) => l.split(/\s+/)).filter((p) => p.length >= 5).map((p) => ({ name: p[0], ttl: p[1], type: p[3], data: p.slice(4).join(" ") })) });
          }
          return;
        }
        if (!net.isIP(target)) {
          try { ip = (await dns.lookup(target, { family: 0, verbatim: false })).address; send({ k: "resolved", name: target, ip }); } catch { send({ k: "error", code: "resolve" }); return; }
        }
        if (isBlockedTarget(ip)) { send({ k: "error", code: "failed", text: "loopback" }); return; }
        const v6 = net.isIPv6(ip); const src = nic?.find((a) => a.family === (v6 ? "IPv6" : "IPv4") && !a.address.startsWith("fe80"))?.address;
        if (via && !src) { send({ k: "error", code: "failed", text: "no address" }); return; }

        if (tool === "ping") {
          const out = await exec("ping", ["-n", "-c", String(int("count", 1, 30, 4)), "-W", "2", "-s", String(int("size", 1, 8972, 56)), ...(b.df === true ? ["-M", "do"] : []), ...(via ? ["-I", via] : []), ip], show);
          const m = /(\d+) packets transmitted, (\d+) received/.exec(out), r = /= ([\d.]+)\/([\d.]+)\/([\d.]+)/.exec(out);
          if (m) send({ k: "ping", sent: Number(m[1]), received: Number(m[2]), ...(r ? { min: Number(r[1]), avg: Number(r[2]), max: Number(r[3]) } : {}) }); else send({ k: "error", code: "failed" });
        } else if (tool === "trace") {
          const mode = String(b.mode ?? "icmp"); const how = mode === "tcp" ? ["-T", "-P", String(int("port", 1, 65535, 443))] : mode === "udp" ? ["-u"] : [];
          const out = await exec("mtr", ["-n", "--json", "-c", "3", "-m", "30", "-G", "2", ...how, ...(src && via ? ["-a", src] : []), ip]);
          try {
            const hubs = (JSON.parse(out) as { report: { hubs: Record<string, number | string>[] } }).report.hubs;
            hubs.forEach((h, i) => send({ k: "hop", hop: { n: i + 1, host: String(h.host), loss: Number(h["Loss%"]), avg: Number(h.Avg), best: Number(h.Best), worst: Number(h.Wrst) } }));
            if (!hubs.length) send({ k: "error", code: "unreachable" });
          } catch { send({ k: "error", code: ctl.signal.aborted ? "timeout" : "failed", text: out.slice(0, 200) }); }
        } else if (tool === "ports") {
          const todo = [...ports];
          const one = (port: number) => new Promise<void>((ok) => {
            const t = Date.now(); const s = net.connect({ host: ip, port, ...(src && via ? { localAddress: src } : {}) }); s.setTimeout(3000);
            const done = (state: "open" | "refused" | "silent" | "unreachable") => { s.destroy(); send({ k: "port", port: { port, state, ms: Date.now() - t } }); ok(); };
            s.once("connect", () => done("open")); s.once("timeout", () => done("silent")); s.once("error", (e: NodeJS.ErrnoException) => done(e.code === "ECONNREFUSED" ? "refused" : e.code === "ETIMEDOUT" ? "silent" : "unreachable"));
          });
          await Promise.all(Array.from({ length: 8 }, async () => { while (todo.length && !ctl.signal.aborted) await one(todo.shift() as number); }));
        } else if (tool === "http") {
          const tls = b.tls !== false; const port = int("port", 1, 65535, tls ? 443 : 80); const t = Date.now();
          await new Promise<void>((ok) => {
            const opt = { host: ip, port, path: "/", method: "GET", headers: { Host: net.isIP(target) ? ip : target, "User-Agent": "gateway-diagnostico" }, timeout: 10_000, signal: ctl.signal, ...(src && via ? { localAddress: src } : {}) };
            const got = (r: http.IncomingMessage) => {
              try {
                let cert; const s = r.socket as TLSSocket;
                if (tls && s && typeof s.getPeerCertificate === "function") {
                  const x = s.getPeerCertificate();
                  const until = x?.valid_to ? new Date(x.valid_to) : null;
                  const validUntil = until && !Number.isNaN(until.getTime()) ? until : null;
                  const first = (v: unknown) => String(Array.isArray(v) ? v[0] : v ?? "");
                  if (x && Object.keys(x).length > 0 && validUntil) {
                    cert = { subject: first(x.subject?.CN) || String(x.subjectaltname ?? "").slice(0, 100), issuer: first(x.issuer?.O) || first(x.issuer?.CN), until: validUntil.toISOString(), days: Math.floor((validUntil.getTime() - Date.now()) / 864e5), trusted: s.authorized, reason: s.authorized ? undefined : String((s.authorizationError as unknown as { code?: string })?.code ?? s.authorizationError ?? "") };
                  }
                }
                send({ k: "http", status: r.statusCode ?? 0, ms: Date.now() - t, location: r.headers.location?.slice(0, 300), server: String(r.headers.server ?? "").slice(0, 80) || undefined, cert });
              } catch (e) {
                send({ k: "error", code: "failed", text: e instanceof Error ? e.message.slice(0, 120) : "" });
              } finally { r.destroy(); ok(); }
            };
            // o certificado é avaliado e mostrado, não exigido: a tela serve justamente para ver o que há de errado nele
            const q = tls ? https.request({ ...opt, agent: false, rejectUnauthorized: false, servername: net.isIP(target) ? "" : target }, got) : http.request({ ...opt, agent: false }, got);
            q.on("timeout", () => q.destroy(Object.assign(new Error("timeout"), { code: "ETIMEDOUT" })));
            q.on("error", (e: NodeJS.ErrnoException) => { send({ k: "error", code: e.code === "ECONNREFUSED" ? "refused" : e.code === "ETIMEDOUT" || e.name === "AbortError" ? "timeout" : /UNREACH/.test(e.code ?? "") ? "unreachable" : "failed", text: e.code ?? e.message.slice(0, 120) }); ok(); }); q.end();
          });
        } else {
          const out = await exec("ip", ["-j", "route", "get", ip, ...(from ? ["from", from] : []), ...(from && iif ? ["iif", iif] : [])]);
          try { const [r] = JSON.parse(out) as { dev: string; gateway?: string; prefsrc?: string }[]; send({ k: "route", dev: r.dev, gateway: r.gateway ?? null, source: r.prefsrc ?? null }); } catch { send({ k: "error", code: "unreachable", text: out.slice(0, 200) }); }
        }
      } catch (e) { send({ k: "error", code: "failed", text: e instanceof Error ? e.message.slice(0, 200) : "" }); }
      finally { clearTimeout(timer); free(); send({ k: "end" }); try { c.close(); } catch { /* já fechado */ } }
    },
  });
  return new Response(stream, { headers: { "Content-Type": "application/x-ndjson; charset=utf-8", "Cache-Control": "no-store, no-transform", "X-Accel-Buffering": "no" } });
}
