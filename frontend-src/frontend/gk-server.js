// Servidor do painel em HTTPS (o "next start" não fala TLS). Uso: node gk-server.js -H <ip> -p <porta http antiga>
//  - 443 (GK_HTTPS_PORT): painel. - porta de -p: só redireciona para HTTPS, nunca serve conteúdo.
// Certificado em GK_TLS_DIR: custom.crt/custom.key, se existirem, senão panel.crt/panel.key (gk-ngfw-tls). Falha fechado sem eles.
const fs = require("fs"), http = require("http"), https = require("https"), net = require("net"), path = require("path");
const next = require("next");
const arg = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : undefined; };
const host = arg("-H"), plain = Number(arg("-p")), secure = Number(process.env.GK_HTTPS_PORT || 443);
if (!host || !Number.isInteger(plain) || plain < 1 || plain > 65535 || !Number.isInteger(secure) || secure < 1 || secure > 65535) {
  console.error("Uso: node gk-server.js -H <ip> -p <porta http>");
  process.exit(1);
}
const BASE = require("./next.config.js").basePath;
// único endereço de quem se aceita o IP do visitante (X-Real-IP): o WAF, que publica o painel em /gateway
const PROXY = process.env.GK_TRUSTED_PROXY || "10.0.0.20";
const DATA = /^\/(api|auth|intel|fix|_next)\//;
const dir = process.env.GK_TLS_DIR || "/etc/gk-ngfw-tls";

const pick = () => (fs.existsSync(path.join(dir, "custom.crt")) && fs.existsSync(path.join(dir, "custom.key")) ? "custom" : "panel");
const files = () => { const n = pick(); return [path.join(dir, `${n}.crt`), path.join(dir, `${n}.key`)]; };
const load = () => { const [c, k] = files(); return { cert: fs.readFileSync(c), key: fs.readFileSync(k), minVersion: "TLSv1.2" }; };
const stamp = () => { try { const [c, k] = files(); return `${c}:${fs.statSync(c).mtimeMs}|${k}:${fs.statSync(k).mtimeMs}`; } catch { return ""; } };

const app = next({ dev: false, dir: __dirname, hostname: host, port: secure });
app.prepare().then(() => {
  const handle = app.getRequestHandler();
  let seen = stamp();
  const server = https.createServer(load(), (req, res) => {
    const peer = (req.socket.remoteAddress || "").replace(/^::ffff:/, "");
    const real = String(req.headers["x-real-ip"] || "");
    const viaWaf = peer === PROXY;
    // o cliente não escolhe estes cabeçalhos: o limite de tentativas de login usa o IP real
    for (const h of Object.keys(req.headers)) if (h.startsWith("x-forwarded-") || h === "forwarded" || h === "x-real-ip") delete req.headers[h];
    req.headers["x-forwarded-for"] = viaWaf && net.isIP(real) ? real : peer;
    if (viaWaf) req.headers["x-forwarded-prefix"] = BASE;
    req.headers["x-forwarded-proto"] = "https";
    res.setHeader("Strict-Transport-Security", "max-age=31536000");
    const u = req.url || "/";
    if (!(u === BASE || u.startsWith(`${BASE}/`) || u.startsWith(`${BASE}?`))) {
      if (!u.startsWith("/")) { res.writeHead(400); return res.end(); }
      // endereço antigo: página é redirecionada; chamadas de dados (scripts) são atendidas no mesmo pedido
      if (!DATA.test(u) && (req.method === "GET" || req.method === "HEAD")) { res.writeHead(307, { Location: BASE + (u.startsWith("/?") ? u.slice(1) : u === "/" ? "" : u), "Cache-Control": "no-store" }); return res.end(); }
      req.url = BASE + u;
    }
    handle(req, res);
  });
  server.on("error", (e) => { console.error("erro no servidor HTTPS:", e.message); process.exit(1); });
  // certificado renovado entra sem reiniciar
  setInterval(() => { const s = stamp(); if (s && s !== seen) { try { server.setSecureContext(load()); seen = s; console.log("certificado recarregado"); } catch (e) { console.error("certificado novo recusado:", e.message); } } }, 60_000).unref();
  server.listen(secure, host, () => console.log(`painel em https://${host}:${secure}`));
  const targetHost = host.includes(":") ? `[${host}]` : host;
  const redir = http.createServer((req, res) => {
    const p = /^\/[^\r\n]*$/.test(req.url || "") ? req.url : "/";
    res.writeHead(308, { Location: `https://${targetHost}${secure === 443 ? "" : `:${secure}`}${p}`, "Cache-Control": "no-store", Connection: "close" }); res.end();
  });
  redir.on("error", (e) => console.error("erro no redirecionador HTTP:", e.message));
  redir.listen(plain, host);
}).catch((e) => { console.error(e); process.exit(1); });
