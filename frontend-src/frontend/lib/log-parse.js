// Leitura dos logs do gateway, linha a linha. Usado pelo painel (tempo real) e pelo gk-log-ingest (banco de logs): os dois
// precisam gerar o mesmo "id" para a mesma linha, senão o registro apareceria duas vezes na tela.
// eslint-disable-next-line @typescript-eslint/no-require-imports -- arquivo comum ao serviço em Node puro
const { createHash } = require("crypto");
const PROTO = { 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 2: "IGMP", 47: "GRE", 50: "ESP" };
const id = (l) => createHash("sha1").update(l).digest("base64url").slice(0, 14);
const port = (v) => { const n = Number(v); return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : undefined; };
const local = (ip) => /^(127\.|::1$)/.test(ip);          // tráfego do próprio servidor consigo mesmo: fora dos monitores
const priv = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);

function firewall(l) {
  const d = JSON.parse(l);
  const m = /^gk:([ADN]):(\S+)/.exec(String(d["oob.prefix"] ?? "")); if (!m) return null;
  if (local(String(d.src_ip ?? ""))) return null;
  const t = Number(d["oob.time.sec"]) * 1000 + Math.floor(Number(d["oob.time.usec"] ?? 0) / 1000);
  if (!Number.isFinite(t)) return null;
  const threat = m[2].startsWith("threat_") || m[2] === "dos" || m[2] === "geo" || m[2] === "crowdsec" || m[2] === "quarantine" || m[2] === "doh";
  return {
    id: id(l), t, mod: threat ? "threats" : "firewall", sub: m[1] === "D" ? "denied" : m[1] === "N" ? "info" : "allowed",
    src: String(d.src_ip ?? ""), dst: String(d.dest_ip ?? ""), sport: port(d.src_port), dport: port(d.dest_port), proto: PROTO[Number(d["ip.protocol"])] ?? String(d["ip.protocol"] ?? ""),
    in: String(d["oob.in"] ?? ""), out: String(d["oob.out"] ?? ""), rule: m[2],
  };
}
// squid: escrito quando a conexão termina
function squid(l) {
  const p = l.split(" "); if (p.length < 7 || !Number(p[0])) return null;
  const src = p[1].replace(/^::ffff:/, ""); if (local(src)) return null;
  const denied = p[2].includes("DENIED"), tunnel = p[5] === "CONNECT";
  const target = p[6]; const m = /^(?:[a-z]+:\/\/)?(?:[^/@\s]+@)?(\[[^\]]+\]|[^:/\s]+)(?::(\d+))?/i.exec(target);
  const virus = p[8] && p[8] !== "-" ? /Threat=([^;%]+)/.exec(p[8])?.[1] ?? "?" : undefined;
  const dst = p[7] && p[7] !== "-" ? p[7].replace(/^::ffff:/, "") : undefined;
  const dport = port(m?.[2]) ?? (tunnel ? 443 : 80);
  const bytes = Math.max(0, Math.floor(Number(p[4]) || 0));
  return { id: id(l), t: Math.round(Number(p[0]) * 1000), mod: virus ? "threats" : "web", sub: denied || virus ? "denied" : tunnel ? "ended" : "allowed", src, dst, text: tunnel ? (m?.[1] ?? target) : target.slice(0, 300), dport, proto: tunnel ? "HTTPS" : "HTTP", bytes, via: "proxy", rule: virus ? `virus_${virus}` : undefined, severity: p[3] };
}
// suricata: o site aparece no instante em que a conexão abre, com ou sem proxy
function eve(l) {
  const d = JSON.parse(l);
  if (!d || typeof d !== "object" || !priv(String(d.src_ip ?? ""))) return null;
  const proxy = d.dest_port === 3128; const http = d.event_type === "http";
  const base = { id: id(l), t: Date.parse(String(d.timestamp ?? "").replace(/([+-]\d\d)(\d\d)$/, "$1:$2")), mod: "web", sub: "allowed", src: d.src_ip, dst: proxy ? undefined : d.dest_ip, sport: port(d.src_port) };
  if (!Number.isFinite(base.t)) return null;
  if (proxy) {
    if (!(http && d.http?.http_method === "CONNECT" && d.http.hostname)) return null;
    const cm = /:(\d+)$/.exec(String(d.http.url ?? ""));
    return { ...base, text: d.http.hostname, dport: port(cm?.[1]) ?? 443, proto: "HTTPS", via: "proxy" };
  }
  if (priv(String(d.dest_ip ?? ""))) return null;
  if (http) return d.http?.hostname ? { ...base, text: `http://${d.http.hostname}${d.http.url ?? ""}`.slice(0, 300), dport: port(d.dest_port), proto: "HTTP", via: "direct" } : null;
  return d.tls?.sni ? { ...base, text: d.tls.sni, dport: port(d.dest_port), proto: "HTTPS", via: "direct" } : null;
}
const FAST = /^(\d\d)\/(\d\d)\/(\d\d\d\d)-(\d\d):(\d\d):(\d\d)\.(\d{3})\d*\s+(.*?)\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\] (?:\[Classification: (.*?)\] )?\[Priority: (\d+)\](?: \{(\S+)\} (\S+) -> (\S+))?/;
// Só extrai :porta quando há colchetes ([ipv6]:porta) ou um único ":" (ipv4:porta), preservando IPv6 sem porta (ex.: fe80::1)
const ends = (e) => {
  if (!e) return [e, undefined];
  let m = /^\[([0-9a-fA-F:]+)\]:(\d+)$/.exec(e);
  if (m) return [m[1], port(m[2])];
  m = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/.exec(e);
  if (m) return [m[1], port(m[2])];
  return [e, undefined];
};
function fast(l) {
  const m = FAST.exec(l); if (!m) return null;
  if (m[10].startsWith("SURICATA ")) return null;       // eventos do decodificador: não são ataques
  const [src, sport] = ends(m[14]), [dst, dport] = ends(m[15]);
  return { id: id(l), t: new Date(+m[3], +m[1] - 1, +m[2], +m[4], +m[5], +m[6], +m[7]).getTime(), mod: "ips", sub: /drop/i.test(m[8]) ? "denied" : "alert", src, sport, dst, dport, proto: m[13], rule: m[9], text: m[10], severity: ({ "1": "Critical", "2": "High", "3": "Medium" })[m[12]] ?? "Low" };
}
function panel(l) {
  const d = JSON.parse(l);
  const auth = d.event !== "action";
  const TEXT = { login_ok: "Signed in", login_fail: "Wrong username or password", login_blocked: "Login blocked after repeated failures", logout: "Signed out", action: "Action requested: {id}" };
  return { id: id(l), t: d.t, mod: auth ? "auth" : "admin", sub: d.event === "login_ok" ? "allowed" : d.event.startsWith("login_") ? "denied" : "info", src: d.ip, user: d.user, text: TEXT[d.event] ?? d.event, rule: d.detail };
}
const SOURCES = [
  { file: "/var/log/gk-firewall/traffic.json", tail: 12_000_000, mods: ["firewall", "threats"], parse: firewall },
  { file: "/var/log/squid/gk/access.log", tail: 4_000_000, mods: ["web", "threats"], parse: squid },
  { file: "/var/log/suricata/eve.json", tail: 25_000_000, mods: ["web"], pre: (l) => l.includes('"event_type":"http"') || l.includes('"event_type":"tls"'), parse: eve },
  { file: "/var/log/suricata/fast.log", tail: 8_000_000, mods: ["ips"], parse: fast },
  { file: process.env.GK_PANEL_LOG || "/var/log/gk-panel/panel.log", tail: 4_000_000, mods: ["auth", "admin"], parse: panel },
];

// evento de administração do backend (GET /api/logs)
function backend(e) {
  let o = {}; try { const p = JSON.parse(e.message); if (p && typeof p === "object") o = p; } catch { /* texto simples */ }
  return { id: `b${e.id}-${e.timestamp}`, t: Date.parse(e.timestamp), mod: "admin", sub: "info", user: e.user ?? undefined, text: String(o.event ?? o.message ?? e.message).slice(0, 300), rule: o.rule_name ? `#${o.rule_id} ${o.rule_name}` : undefined };
}
module.exports = { SOURCES, backend, local };
