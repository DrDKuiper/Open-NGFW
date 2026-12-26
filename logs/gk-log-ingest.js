// Grava os logs do gateway no ClickHouse (gk.events), a cada 2 s. Roda como ngfw, só lê os arquivos.
// A posição só avança depois que o banco confirma: se ele cair, os registros entram quando voltar. Linha repetida tem o mesmo id
// e é descartada pelo ReplacingMergeTree. Guarda GK_LOG_DAYS dias ou até GK_LOG_MAX_GB, o que vier primeiro (apaga o dia mais antigo).
const fs = require("fs"), path = require("path"), zlib = require("zlib"), readline = require("readline");
const { SOURCES, backend, local } = require("./log-parse.js");
const DAYS = Number(process.env.GK_LOG_DAYS || 90), MAX = Number(process.env.GK_LOG_MAX_GB || 8) * 1e9, MIN_FREE = 4e9;
const URL_ = process.env.GK_CLICKHOUSE_URL || "http://127.0.0.1:8123", TABLE = process.env.GK_LOG_TABLE || "gk.events";
const STATE = path.join(process.env.STATE_DIRECTORY || "/var/lib/gk-ngfw-logs", "pos.json");
const KEY_PATH = process.env.GK_CLICKHOUSE_KEY_FILE || (process.env.CREDENTIALS_DIRECTORY ? path.join(process.env.CREDENTIALS_DIRECTORY, "ingest.key") : "/etc/gk-ngfw-logs/ingest.key");
const KEY = fs.readFileSync(KEY_PATH, "utf8").trim();
const CHUNK = 8_000_000, BATCH = 20_000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function sql(query, body) {
  const r = await fetch(`${URL_}/?query=${encodeURIComponent(query)}`, { method: "POST", body: body ?? "", headers: { "X-ClickHouse-User": "gk_ingest", "X-ClickHouse-Key": KEY }, signal: AbortSignal.timeout(60_000) });
  const t = await r.text(); if (!r.ok) throw new Error(t.slice(0, 300)); return t;
}
const cleanPort = (v) => (Number.isInteger(v) && v >= 0 && v <= 65535 ? v : undefined);
async function save(evs) {
  const lo = Date.now() - DAYS * 864e5, hi = Date.now() + 864e5;
  const rows = evs
    .filter((e) => e && Number.isFinite(e.t) && e.t > lo && e.t < hi && !(e.src && local(e.src) && e.mod !== "admin" && e.mod !== "auth"))
    .map((e) => {
      const out = { ...e, t: (e.t / 1000).toFixed(3) };
      const sp = cleanPort(out.sport); if (sp === undefined) delete out.sport; else out.sport = sp;
      const dp = cleanPort(out.dport); if (dp === undefined) delete out.dport; else out.dport = dp;
      if (out.bytes !== undefined) out.bytes = Math.max(0, Math.floor(Number(out.bytes) || 0));
      return out;
    });
  for (let i = 0; i < rows.length; i += BATCH) await sql(`INSERT INTO ${TABLE} SETTINGS input_format_null_as_default=1 FORMAT JSONEachRow`, rows.slice(i, i + BATCH).map((e) => JSON.stringify(e)).join("\n"));
  return rows.length;
}
const parse = (s, lines) => { const out = []; for (const l of lines) { if (!l || (s.pre && !s.pre(l))) continue; try { const e = s.parse(l); if (e) out.push(e); } catch { /* linha incompleta */ } } return out; };

let st = { files: {}, seen: [] };
try { st = JSON.parse(fs.readFileSync(STATE, "utf8")); } catch { /* primeira vez */ }
const keep = () => { fs.writeFileSync(STATE + ".tmp", JSON.stringify(st)); fs.renameSync(STATE + ".tmp", STATE); };

// arquivo rotacionado: lê o que faltava na cópia anterior (.1 ou .1.gz)
async function leftover(s, at) {
  for (const f of [`${s.file}.1`, `${s.file}.1.gz`]) {
    if (!fs.existsSync(f)) continue;
    let input;
    if (f.endsWith(".gz")) {
      let skip = at;
      const rs = fs.createReadStream(f);
      const gz = zlib.createGunzip();
      const tr = new (require("stream").Transform)({ transform(b, _, cb) { if (skip >= b.length) { skip -= b.length; return cb(); } const x = b.subarray(skip); skip = 0; cb(null, x); } });
      rs.on("error", (e) => tr.destroy(e));
      gz.on("error", (e) => tr.destroy(e));
      input = rs.pipe(gz).pipe(tr);
    } else {
      input = fs.createReadStream(f, { start: at });
      input.on("error", (e) => input.destroy(e));
    }
    let buf = [];
    for await (const l of readline.createInterface({ input, crlfDelay: Infinity })) { buf.push(l); if (buf.length >= 50_000) { await save(parse(s, buf)); buf = []; } }
    await save(parse(s, buf)); return;
  }
}
async function follow(s) {
  let i; try { i = fs.statSync(s.file); } catch { return false; }
  let p = st.files[s.file];
  if (p && (p.ino !== i.ino || i.size < p.at)) { await leftover(s, p.at).catch((e) => { if (e.name === "TypeError" || /ClickHouse|fetch|DB::/.test(e.message)) throw e; console.error("cópia rotacionada ilegível:", e.message); }); p = undefined; }
  p ??= { ino: i.ino, at: 0 };
  if (i.size === p.at) { st.files[s.file] = p; return false; }
  const fd = fs.openSync(s.file, "r"); let b;
  try { b = Buffer.alloc(Math.min(CHUNK, i.size - p.at)); b = b.subarray(0, fs.readSync(fd, b, 0, b.length, p.at)); } finally { fs.closeSync(fd); }
  const end = b.lastIndexOf(10) + 1;
  if (!end) { if (b.length === CHUNK) p.at += b.length; st.files[s.file] = p; return false; }      // linha ainda sendo escrita
  await save(parse(s, b.subarray(0, end).toString("utf8").split("\n")));
  st.files[s.file] = { ino: i.ino, at: p.at + end }; keep();
  return p.at + end < i.size;
}
async function admin() {
  let rows; try { const r = await fetch(`${process.env.OPEN_NGFW_BACKEND_URL || "http://127.0.0.1:3000"}/api/logs?limit=200`, { headers: { Authorization: `Bearer ${process.env.OPEN_NGFW_API_TOKEN}` }, signal: AbortSignal.timeout(10_000) }); if (!r.ok) return; rows = (await r.json()).map(backend); } catch { return; }
  const old = new Set(st.seen); const add = rows.filter((e) => !old.has(e.id));
  if (add.length) { await save(add); st.seen = [...add.map((e) => e.id), ...st.seen].slice(0, 1000); keep(); }
}
async function prune() {
  const [db, tb] = TABLE.split(".");
  const parts = (await sql(`SELECT partition, sum(bytes_on_disk) FROM system.parts WHERE active AND database='${db}' AND table='${tb}' GROUP BY partition ORDER BY partition FORMAT TSV`)).trim().split("\n").filter(Boolean).map((l) => l.split("\t")).map(([p, n]) => ({ p, n: Number(n) }));
  const oldest = new Date(Date.now() - DAYS * 864e5).toISOString().slice(0, 10).replace(/-/g, "");
  let total = parts.reduce((a, x) => a + x.n, 0); const f = fs.statfsSync(process.env.GK_LOG_DIR || "/var/lib/clickhouse"); let free = f.bavail * f.bsize;
  while (parts.length > 1 && (parts[0].p < oldest || total > MAX || free < MIN_FREE)) {
    const x = parts.shift(); if (!/^\d{8}$/.test(x.p)) continue;
    await sql(`ALTER TABLE ${TABLE} DROP PARTITION ${x.p}`); total -= x.n; free += x.n; console.log(`dia ${x.p} apagado (${(x.n / 1e6).toFixed(0)} MB)`);
  }
}
(async () => {
  let down = false, nextAdmin = 0, nextPrune = 0;
  for (;;) {
    try {
      let more = false;
      for (const s of SOURCES) {
        try { more = (await follow(s)) || more; }
        catch (e) { console.error(`erro ao processar ${s.file}:`, e.message); }
      }
      if (Date.now() > nextAdmin) { nextAdmin = Date.now() + 10_000; await admin(); }
      if (Date.now() > nextPrune) { nextPrune = Date.now() + 3600_000; await prune(); }
      if (down) { down = false; console.log("banco de volta"); }
      if (!more) await sleep(2000);
    } catch (e) { if (!down) { down = true; console.error("sem gravar, tentando de novo:", e.message); } await sleep(10_000); }
  }
})();
