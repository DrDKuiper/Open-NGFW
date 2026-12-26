"use client";

import Link from "next/link";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Ban, CheckCircle2, Columns, Download, Eraser, FlaskConical, Info, Pause, Play, Search, ShieldAlert, X } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { fieldClass } from "@/components/crud";
import DetailDialog from "@/components/DetailDialog";
import { flag, useIntel } from "@/lib/intel";
import { Ev, Filt, MODS, Mod, Sub } from "@/lib/logs";
import { Rule, loadRules, loadZones } from "@/lib/policy";
import { size as big } from "@/lib/stats";
import { useI18n } from "@/lib/i18n";

const KEEP = 2000, KEEP_OLD = 20_000, STEP = 300;       // depois de buscar antigos, a tela guarda mais
const SUB: Record<Sub, { label: string; cls: string; Icon: typeof Ban }> = {
  allowed: { label: "Allowed", cls: "text-emerald-700 dark:text-emerald-400", Icon: CheckCircle2 }, denied: { label: "Denied", cls: "text-rose-700 dark:text-rose-400", Icon: Ban },
  alert: { label: "Alert", cls: "text-amber-700 dark:text-amber-400", Icon: ShieldAlert }, info: { label: "Info", cls: "text-sky-700 dark:text-sky-400", Icon: Info }, ended: { label: "Ended", cls: "text-muted-foreground", Icon: CheckCircle2 },
};
type Col = "mod" | "name" | "src" | "sport" | "dst" | "dport" | "proto" | "in" | "out" | "rule" | "text" | "bytes" | "severity" | "user";
const LABEL: Record<Col, string> = { mod: "Log", name: "Machine", src: "Source IP", sport: "Source port", dst: "Destination IP", dport: "Destination port", proto: "Protocol", in: "Incoming interface", out: "Outgoing interface", rule: "Rule", text: "Details", bytes: "Size", severity: "Severity", user: "User" };
const COLS: Record<Mod | "all", Col[]> = {
  all: ["mod", "name", "src", "dst", "dport", "proto", "rule", "text"], firewall: ["name", "src", "sport", "dst", "dport", "proto", "in", "out", "rule"], web: ["name", "src", "text", "dport", "proto", "bytes"],
  ips: ["severity", "text", "name", "src", "dst", "dport", "proto", "rule"], threats: ["name", "src", "dst", "dport", "proto", "rule", "text"], auth: ["text", "user", "src", "name"], admin: ["text", "rule", "user", "src"],
};
// filtros que o banco aplica; os demais (máquina, regra, zona…) dependem de nomes que só a tela conhece
const IN_DB = new Set<string>(["sub", "src", "dst", "sport", "dport", "proto", "user"]);
type Store = { first: number; rows: number; bytes: number } | null;
const LOCAL = (ms: number) => new Date(ms - new Date(ms).getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
type Filter = { col: Col | "sub"; op: "is" | "not"; value: string };
const size = (n?: number) => (n === undefined ? "" : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} kB` : `${n} B`);
const mono = new Set<Col>(["src", "dst", "sport", "dport"]);
// no modo compacto estas colunas entram na célula do endereço
const JOINED = new Set<Col>(["name", "sport", "dport", "proto"]);

export default function LogViewer() {
  const { t, locale } = useI18n();
  const [mod, setMod] = useState<Mod | "all">("all");
  const [minutes, setMinutes] = useState(0);
  const [range, setRange] = useState<{ since: number; until: number } | null>(null);
  const [store, setStore] = useState<Store | undefined>(undefined);
  const [show, setShow] = useState(STEP);
  const [older, setOlder] = useState<{ busy: boolean; done: boolean; error: string }>({ busy: false, done: false, error: "" });
  const cursor = useRef(0); const base = useRef(0); const keep = useRef(KEEP); const view = useRef(0);
  const [typed, setTyped] = useState("");
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<Ev[]>([]);
  const [paused, setPaused] = useState(false);
  const [waiting, setWaiting] = useState(0);
  const [state, setState] = useState<"connecting" | "live" | "lost">("connecting");
  const [filters, setFilters] = useState<Filter[]>([]);
  const [draft, setDraft] = useState<Filter | null>(null);
  const [hidden, setHidden] = useState<Col[]>([]);
  const [pick, setPick] = useState(false);
  const [open, setOpen] = useState<Ev | null>(null);
  const [group, setGroup] = useState(true);
  const [rules, setRules] = useState<Rule[]>([]);
  const [ifs, setIfs] = useState<Record<string, string>>({});
  const held = useRef<Ev[]>([]);
  const stop = useRef(false);
  stop.current = paused;

  useEffect(() => { setMod((MODS.find((m) => m.id === new URLSearchParams(window.location.search).get("module"))?.id ?? "all") as Mod | "all"); loadRules().then(setRules).catch(() => {}); loadZones().then((z) => setIfs(Object.fromEntries(z.map((x) => [x.iface, `${x.zone} · ${x.alias}`])))).catch(() => {}); }, []);
  // busca vinda de outra tela: /logs?q=1.2.3.4
  useEffect(() => { const x = new URLSearchParams(window.location.search).get("q")?.slice(0, 100); if (x) { setTyped(x); setQ(x); } }, []);
  useEffect(() => { const i = setTimeout(() => setQ(typed.trim()), 400); return () => clearTimeout(i); }, [typed]);
  const when = useMemo((): Record<string, string> => (range ? { since: String(range.since), until: String(range.until) } : { minutes: String(minutes) }), [range, minutes]);
  useEffect(() => {
    setRows([]); setShow(STEP); setOlder({ busy: false, done: false, error: "" }); cursor.current = 0; keep.current = KEEP; view.current++; held.current = []; setWaiting(0); setState("connecting");
    const es = new EventSource(`/intel/logs?${new URLSearchParams({ module: mod, q, ...when })}`);
    const merge = (old: Ev[], add: Ev[]) => { const have = new Set(old.map((r) => r.id)); const fresh = add.filter((r) => !have.has(r.id)); return fresh.length ? [...fresh, ...old].sort((a, b) => b.t - a.t).slice(0, keep.current) : old; };
    const on = (e: MessageEvent) => {
      const add = JSON.parse(e.data) as Ev[]; setState("live");
      if (stop.current) { held.current = merge(held.current, add); setWaiting(held.current.length); } else setRows((r) => merge(r, add));
    };
    es.addEventListener("history", (e) => { const h = JSON.parse((e as MessageEvent).data) as Ev[]; if (h.length && !cursor.current) cursor.current = base.current = h[h.length - 1].t; on(e as MessageEvent); }); es.addEventListener("store", (e) => setStore(JSON.parse((e as MessageEvent).data))); es.addEventListener("rows", on); es.onopen = () => setState("live");
    // sessão vencida não reconecta: o servidor responde 401 e o navegador desiste
    es.onerror = () => setState(es.readyState === EventSource.CLOSED ? "lost" : "connecting");
    return () => es.close();
  }, [mod, q, when]);
  const resume = () => { setPaused(false); setRows((r) => { const have = new Set(r.map((x) => x.id)); return [...held.current.filter((x) => !have.has(x.id)), ...r].sort((a, b) => b.t - a.t).slice(0, keep.current); }); held.current = []; setWaiting(0); };

  const text = useMemo(() => {
    const RULE: Record<string, string> = { default: t("Default policy"), gateway: t("Access to the panel or SSH"), proxy: t("Connection to the proxy"), vpn: "VPN", dos: t("DoS limit"), geo: t("Blocked country"), crowdsec: "CrowdSec", dnat: "DNAT" };
    return (r: Ev, c: Col | "sub"): string => {
      switch (c) {
        case "sub": return t(SUB[r.sub].label);
        case "mod": return t(MODS.find((m) => m.id === r.mod)?.title ?? r.mod);
        case "rule": {
          if (!r.rule) return "";
          if (r.mod === "ips") return `SID ${r.rule}`;
          if (r.mod !== "firewall" && r.mod !== "threats") return r.rule;
          if (r.rule.startsWith("virus_")) return t("Virus: {n}", { n: r.rule.slice(6) });
          if (r.rule.startsWith("threat_")) return t("List: {n}", { n: r.rule.slice(7).replace(/_/g, " ") });
          const x = rules.find((y) => y.id === r.rule); return RULE[r.rule] ?? `#${r.rule}${x ? ` ${x.name}` : ""}`;
        }
        case "text": return r.mod === "auth" || r.mod === "admin" ? t(r.text ?? "", { id: r.rule ?? "" }) : `${r.text ?? ""}${r.mod === "web" && r.via === "direct" ? ` (${t("without proxy")})` : ""}`;
        case "in": case "out": return r[c] ? ifs[r[c] as string] ?? (r[c] as string) : "";
        case "bytes": return size(r.bytes);
        case "severity": return r.severity ? t(r.severity) : "";
        case "name": return "";
        default: return String(r[c] ?? "");
      }
    };
  }, [t, rules, ifs]);

  const cols = COLS[mod].filter((c) => !hidden.includes(c));
  // 0 = todas as colunas, 1 = endereço junto com porta e máquina, 2 = lista. Mede a tabela e só desce quando ela não cabe.
  const box = useRef<HTMLDivElement>(null);
  const [fit, setFit] = useState({ w: 0, mode: 0 });
  useEffect(() => {
    const el = box.current; if (!el) return;
    const o = new ResizeObserver(() => { const w = el.clientWidth; setFit((f) => (f.w === w ? f : { w, mode: 0 })); });
    o.observe(el); return () => o.disconnect();
  }, []);
  const colKey = cols.join();
  useEffect(() => { setFit((f) => ({ ...f, mode: 0 })); }, [colKey]);
  useLayoutEffect(() => { const el = box.current; if (el && fit.w && fit.mode < 2 && el.scrollWidth > el.clientWidth + 1) setFit((f) => ({ ...f, mode: f.mode + 1 })); });
  const seenCols = fit.mode ? cols.filter((c) => !JOINED.has(c)) : cols;
  const pad = fit.mode ? "px-2" : "px-3";
  const has = (c: Col) => fit.mode > 0 && cols.includes(c);
  const head = useMemo(() => rows.slice(0, show * 2), [rows, show]);
  const intel = useIntel(useMemo(() => head.flatMap((r) => [r.src, r.dst]).filter((x): x is string => !!x && x !== "-"), [head]), { locale });
  const nameOf = (r: Ev) => (r.src && intel[r.src]?.local?.hostname?.split(".")[0]) || "";
  const val = (r: Ev, c: Col | "sub") => (c === "name" ? nameOf(r) : text(r, c));
  const matching = rows.filter((r) => filters.every((f) => (val(r, f.col).toLowerCase().includes(f.value.toLowerCase())) === (f.op === "is")));
  // o mesmo acesso repetido em sequência vira uma linha só, com a contagem
  const shown = useMemo(() => {
    if (!group) return matching.map((r) => ({ r, n: 1 }));
    const out: { r: Ev; n: number }[] = []; const last = new Map<string, { r: Ev; n: number; t: number }>();
    for (const r of matching) {
      const k = [r.mod, r.sub, r.src, r.dst, r.dport, r.proto, r.rule, r.text].join("|"); const g = last.get(k);
      if (g && g.t - r.t < 300_000) { g.n++; g.t = r.t; } else { const e = { r, n: 1, t: r.t }; last.set(k, e); out.push(e); }
    }
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, filters, group, intel]);
  // busca no banco o que é mais antigo que o último registro lido, já com os filtros que ele entende
  const dbf = useMemo((): Filt[] => filters.flatMap((f): Filt[] => {
    if (f.col === "sub") { const k = (Object.keys(SUB) as Sub[]).filter((s) => t(SUB[s].label).toLowerCase().includes(f.value.toLowerCase())); return [{ col: "sub", op: f.op, value: k.join(",") || "-" }]; }
    return IN_DB.has(f.col) || (f.col === "text" && !["all", "auth", "admin"].includes(mod)) ? [{ col: f.col, op: f.op, value: f.value }] : [];
  }), [filters, mod, t]);
  const fetchOlder = async (before: number) => {
    const v = view.current; setOlder({ busy: true, done: false, error: "" });
    try {
      const r = await fetch(`/intel/logs/history?${new URLSearchParams({ module: mod, q, ...when, before: String(before), f: JSON.stringify(dbf) })}`, { cache: "no-store" });
      if (!r.ok) throw new Error(); const d = (await r.json()) as { rows: Ev[]; more: boolean }; if (v !== view.current) return;
      keep.current = KEEP_OLD; if (d.rows.length) cursor.current = d.rows[d.rows.length - 1].t - (d.more && d.rows[0].t === d.rows[d.rows.length - 1].t ? 1 : 0);
      setRows((old) => { const have = new Set(old.map((x) => x.id)); return [...old, ...d.rows.filter((x) => !have.has(x.id))].sort((a, b) => b.t - a.t).slice(0, KEEP_OLD); });
      setOlder({ busy: false, done: !d.more, error: "" });
    } catch { if (v === view.current) setOlder({ busy: false, done: false, error: t("The log database did not answer. Only recent records are shown.") }); }
  };
  // filtro novo: procura no período inteiro, não só no que já está na tela
  useEffect(() => { if (!cursor.current) return; setShow(STEP); view.current++; if (dbf.length) fetchOlder(Date.now()); else { cursor.current = base.current; setRows((r) => r.filter((x) => x.t >= base.current)); setOlder({ busy: false, done: false, error: "" }); } /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [dbf]);
  const more = () => { setShow(show + STEP); if (shown.length < show + STEP && !older.done) fetchOlder(cursor.current || Date.now()); };
  const add = (col: Col | "sub", value: string, op: "is" | "not" = "is") => value && setFilters((f) => [...f.filter((x) => !(x.col === col && x.value === value)), { col, op, value }]);
  const csv = () => {
    // célula que começa com = + - @ viraria fórmula na planilha
    const esc = (v: string) => `"${(/^[=+\-@\t]/.test(v) ? "'" : "") + v.replace(/"/g, '""')}"`;
    const body = [[t("Time"), t("Result"), ...cols.map((c) => t(LABEL[c]))], ...shown.map(({ r }) => [new Date(r.t).toISOString(), val(r, "sub"), ...cols.map((c) => val(r, c))])].map((l) => l.map(esc).join(";")).join("\r\n");
    const url = URL.createObjectURL(new Blob(["\ufeff" + body], { type: "text/csv;charset=utf-8" })); const a = document.createElement("a"); a.href = url; a.download = `log-${mod}-${new Date().toISOString().slice(0, 16).replace(":", "")}.csv`; a.click(); URL.revokeObjectURL(url);
  };
  const dirty = filters.length > 0 || !!typed || minutes > 0 || !!range;
  const place = (ip?: string) => { const i = ip ? intel[ip] : undefined; return i?.cc ? <span className="ml-1.5 text-xs text-muted-foreground" title={[i.country, i.org].filter(Boolean).join(" · ")}>{flag(i.cc)} {i.cc}</span> : null; };

  const when2 = (r: Ev) => new Date(r.t).toLocaleString(locale, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const result = (r: Ev, n: number) => { const S = SUB[r.sub]; return <span className={`flex items-center gap-1.5 whitespace-nowrap font-medium ${S.cls}`}><S.Icon className="h-3.5 w-3.5 flex-none" aria-hidden="true" />{t(S.label)}{n > 1 && <span className="rounded-full bg-muted px-1.5 text-xs font-normal text-muted-foreground" title={t("{n} equal records in 5 minutes", { n })}>×{n}</span>}</span>; };
  const addr = (r: Ev, c: "src" | "dst") => {
    const port = c === "src" ? has("sport") && r.sport : has("dport") && r.dport; const under = c === "src" ? has("name") && nameOf(r) : has("proto") && val(r, "proto");
    return <>{r[c] ? <span>{r[c]}{port ? <span className="text-muted-foreground">:{port}</span> : null}{place(r[c])}</span> : "—"}{under ? <span className={fit.mode === 1 ? "block text-xs text-muted-foreground" : "ml-1.5 text-xs text-muted-foreground"}>{under}</span> : null}</>;
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-2xl font-semibold tracking-tight">{t("Log viewer")}</h1>
        <span role="status" className="flex items-center gap-2 text-[13px]"><span className={`h-2 w-2 rounded-full ${paused ? "bg-slate-400" : state === "live" ? "bg-emerald-500" : state === "lost" ? "bg-rose-500" : "bg-amber-500"}`} aria-hidden="true" />{paused ? t("Paused · {n} new", { n: waiting }) : state === "live" ? (range ? t("Closed period") : t("Live")) : state === "lost" ? t("Connection lost. Sign in again.") : t("Connecting…")}</span>
        <Button size="sm" variant="outline" asChild><Link href="/firewall/rules?test=1"><FlaskConical className="mr-2 h-3.5 w-3.5" />{t("Test the policy")}</Link></Button>
      </div>

      <Card>
        <div className="flex flex-wrap items-center gap-2 border-b border-border p-2.5">
          <Button size="sm" onClick={() => (paused ? resume() : setPaused(true))}>{paused ? <Play className="mr-2 h-3.5 w-3.5" /> : <Pause className="mr-2 h-3.5 w-3.5" />}{paused ? t("Resume") : t("Pause")}</Button>
          <Button size="sm" variant="outline" onClick={() => setRows([])} title={t("Clear the screen")} aria-label={t("Clear the screen")}><Eraser className="h-4 w-4" /></Button>
          <Button size="sm" variant="outline" onClick={csv} title={t("Export CSV")} aria-label={t("Export CSV")}><Download className="h-4 w-4" /></Button>
          <div className="relative"><Button size="sm" variant="outline" aria-expanded={pick} onClick={() => setPick(!pick)} title={t("Columns")} aria-label={t("Columns")}><Columns className="h-4 w-4" /></Button>
            {pick && <div className="absolute left-0 z-20 mt-1 w-56 rounded-md border border-border bg-popover p-2 shadow-lg">{COLS[mod].map((c) => <label key={c} className="flex items-center gap-2 px-1 py-1 text-[13px]"><input type="checkbox" checked={!hidden.includes(c)} onChange={(e) => setHidden(e.target.checked ? hidden.filter((x) => x !== c) : [...hidden, c])} />{t(LABEL[c])}</label>)}</div>}</div>
          <select className={`${fieldClass} !w-auto sm:ml-auto`} aria-label={t("Log")} value={mod} onChange={(e) => { setMod(e.target.value as Mod | "all"); setFilters([]); setPick(false); }}>{MODS.map((m) => <option key={m.id} value={m.id}>{t(m.title)}</option>)}</select>
          <div className="relative w-full sm:w-64"><Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" aria-hidden="true" /><Input className="h-9 pl-8 text-base sm:text-sm" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder={t("IP, port, site, user…")} aria-label={t("Search the logs")} /></div>
        </div>
        <div className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/50 px-2.5 py-2 text-[13px]">
          {filters.length === 0 && !draft && <span className="text-muted-foreground">{t("No active filter")}</span>}
          {filters.map((f, i) => <span key={i} className="flex items-center gap-1 rounded bg-blue-600 py-0.5 pl-2 pr-1 text-white">{f.col === "sub" ? t("Result") : t(LABEL[f.col])} {f.op === "is" ? "=" : "≠"} {f.value}<button aria-label={`${t("Remove filter")}: ${f.value}`} className="rounded p-0.5 hover:bg-white/20" onClick={() => setFilters(filters.filter((_, n) => n !== i))}><X className="h-3 w-3" /></button></span>)}
          {draft ? (
            <form className="flex flex-wrap items-center gap-1.5" onSubmit={(e) => { e.preventDefault(); add(draft.col, draft.value.trim(), draft.op); setDraft(null); }}>
              <select className={`${fieldClass} !h-8 !w-auto`} aria-label={t("Field")} value={draft.col} onChange={(e) => setDraft({ ...draft, col: e.target.value as Col })}><option value="sub">{t("Result")}</option>{COLS[mod].map((c) => <option key={c} value={c}>{t(LABEL[c])}</option>)}</select>
              <select className={`${fieldClass} !h-8 !w-auto`} aria-label={t("Condition")} value={draft.op} onChange={(e) => setDraft({ ...draft, op: e.target.value as Filter["op"] })}><option value="is">{t("contains")}</option><option value="not">{t("does not contain")}</option></select>
              <Input autoFocus className="h-8 w-40 text-base sm:text-sm" aria-label={t("Value")} value={draft.value} onChange={(e) => setDraft({ ...draft, value: e.target.value })} />
              <Button size="sm" className="h-8" type="submit">{t("Add")}</Button><Button size="sm" className="h-8" variant="ghost" type="button" onClick={() => setDraft(null)}>{t("Cancel")}</Button>
            </form>
          ) : <Button size="sm" variant="outline" className="h-8" onClick={() => setDraft({ col: "sub", op: "is", value: "" })}>{t("Add filter")}</Button>}
          <select className={`${fieldClass} !h-8 !w-auto`} aria-label={t("Period")} value={range ? -1 : minutes} onChange={(e) => { const n = Number(e.target.value); if (n < 0) setRange({ since: Date.now() - 864e5, until: Date.now() }); else { setRange(null); setMinutes(n); } }}><option value={0}>{t("Any time")}</option><option value={5}>{t("Last 5 minutes")}</option><option value={15}>{t("Last 15 minutes")}</option><option value={60}>{t("Last hour")}</option><option value={1440}>{t("Last 24 hours")}</option><option value={10080}>{t("Last 7 days")}</option><option value={43200}>{t("Last 30 days")}</option><option value={-1}>{t("Choose the period…")}</option></select>
          {range && (["since", "until"] as const).map((k) => <label key={k} className="flex items-center gap-1.5">{t(k === "since" ? "From" : "to")}<input type="datetime-local" className={`${fieldClass} !h-8 !w-auto`} max={LOCAL(Date.now())} value={LOCAL(range[k])} onChange={(e) => { const n = new Date(e.target.value).getTime(); if (n) setRange({ ...range, [k]: n + (k === "until" ? 59_999 : 0) }); }} /></label>)}
          <label className="flex items-center gap-1.5"><input type="checkbox" checked={group} onChange={(e) => setGroup(e.target.checked)} />{t("Group repeated")}</label>
          {dirty && <Button size="sm" variant="ghost" className="ml-auto h-8" onClick={() => { setFilters([]); setTyped(""); setMinutes(0); setRange(null); }}>{t("Reset")}</Button>}
        </div>
        <div ref={box} className="relative max-h-[calc(100vh-290px)] min-h-[320px] overflow-auto">
          {fit.mode === 2 ? (
            <ul className="divide-y divide-border text-[13px]">
              {shown.slice(0, show).map(({ r, n }) => { const more = (["rule", "text", "user", "severity", "bytes"] as Col[]).filter((c) => cols.includes(c) && val(r, c)); const ways = (["in", "out"] as Col[]).filter((c) => cols.includes(c) && val(r, c)).map((c) => val(r, c)).join(" → "); return (
                <li key={r.id}><button type="button" onClick={() => setOpen(r)} className="block w-full space-y-1 px-3 py-2.5 text-left hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none">
                  <span className="flex items-center gap-2">{result(r, n)}{cols.includes("mod") && <span className="truncate text-xs text-muted-foreground">{val(r, "mod")}</span>}<span className="ml-auto whitespace-nowrap text-xs tabular-nums text-muted-foreground">{when2(r)}</span></span>
                  {(r.src || r.dst) && <span className="flex flex-wrap items-baseline gap-x-2 tabular-nums"><span>{addr(r, "src")}</span>{r.dst && <><span aria-hidden="true" className="text-muted-foreground">→</span><span>{addr(r, "dst")}</span></>}</span>}
                  {(more.length > 0 || ways) && <span className="line-clamp-2 text-muted-foreground [overflow-wrap:anywhere]">{[...more.map((c) => val(r, c)), ways].filter(Boolean).join(" · ")}</span>}
                </button></li>); })}
            </ul>
          ) : (
          <table data-nostack="" className="w-full text-[13px]">
            <thead className="sticky top-0 z-10 bg-card shadow-[0_1px_0_hsl(var(--border))]"><tr className="text-left text-xs text-muted-foreground"><th className={`${pad} py-2 font-medium`}>{t("Time")}</th><th className={`${pad} py-2 font-medium`}>{t("Result")}</th>{seenCols.map((c) => <th key={c} className={`whitespace-nowrap ${pad} py-2 font-medium`}>{c === "text" ? <span className="block min-w-[9rem]">{t(LABEL[c])}</span> : t(LABEL[c])}</th>)}</tr></thead>
            <tbody className="divide-y divide-border">
              {shown.slice(0, show).map(({ r, n }) => { return (
                <tr key={r.id} tabIndex={0} onClick={() => setOpen(r)} onKeyDown={(e) => e.key === "Enter" && setOpen(r)} className="cursor-pointer hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none">
                  <td className={`whitespace-nowrap ${pad} py-1.5 tabular-nums`}>{when2(r)}</td>
                  <td className={`${pad} py-1.5`}>{result(r, n)}</td>
                  {seenCols.map((c) => <td key={c} title={c === "text" || c === "rule" ? val(r, c) : undefined} className={`${pad} py-1.5 ${mono.has(c) ? "whitespace-nowrap tabular-nums" : c === "text" ? "w-full max-w-0 truncate" : c === "rule" ? fit.mode ? "max-w-36 truncate" : "max-w-52 truncate" : "whitespace-nowrap"}`}>{c === "src" || c === "dst" ? addr(r, c) : val(r, c) || "—"}</td>)}
                </tr>); })}
            </tbody>
          </table>)}
          {shown.length === 0 && <p className="px-4 py-12 text-center text-sm text-muted-foreground">{state === "connecting" ? t("Loading…") : dirty ? t("Nothing matches. New records that match appear here on their own.") : t("No records yet. New ones appear here on their own.")}</p>}
          {state !== "connecting" && !(older.done && shown.length <= show) && <div className="flex items-center justify-center gap-3 border-t border-border p-3"><Button size="sm" variant="outline" onClick={more} disabled={older.busy}>{older.busy ? t("Searching…") : t("Load older")}</Button></div>}
          {older.error && <p role="alert" className="px-4 pb-3 text-center text-[13px] text-rose-700 dark:text-rose-300">{older.error}</p>}
        </div>
        <p className="border-t border-border bg-muted/50 px-3 py-1.5 text-xs text-muted-foreground">{t("{a} records on screen of {b} loaded", { a: Math.min(shown.length, show), b: rows.length })}{store && ` · ${t("{n} stored since {d}, using {s}", { n: store.rows.toLocaleString(locale), d: new Date(store.first).toLocaleDateString(locale), s: big(store.bytes) })}`}</p>
      </Card>

      {open && (
        <DetailDialog onClose={() => setOpen(null)} tone={SUB[open.sub].cls} title={`${t(SUB[open.sub].label)} · ${text(open, "mod")}`}
          facts={[
            ["Time", new Date(open.t).toLocaleString(locale)], ["Protocol", val(open, "proto")], ["Rule", val(open, "rule")], ["User", val(open, "user")],
            [open.mod === "web" || open.via === "proxy" ? "HTTP status" : "Severity", val(open, "severity")], ["Size", val(open, "bytes")], ["Path", open.mod === "web" ? t(open.via === "direct" ? "Without proxy" : "Through the proxy") : ""],
            ["Incoming interface", val(open, "in")], ["Outgoing interface", val(open, "out")], [open.mod === "web" ? "Site" : "Details", open.mod === "web" ? open.text ?? "" : val(open, "text"), true],
          ]}
          source={{ ip: open.src, port: open.sport, action: <Button size="sm" variant="outline" onClick={() => { setTyped(open.src as string); setOpen(null); }}>{t("Only this address")}</Button> }}
          destination={{ ip: open.dst, port: open.dport, action: <Button size="sm" variant="outline" onClick={() => { setTyped(open.dst as string); setOpen(null); }}>{t("Only this address")}</Button> }}
          actions={open.mod === "firewall" && /^\d+$/.test(open.rule ?? "") ? <Button size="sm" variant="outline" asChild><Link href={`/firewall/rules/${open.rule}`}>{t("Open the rule")}</Link></Button>
            : open.mod === "web" && open.sub === "denied" ? <Button size="sm" variant="outline" asChild><Link href="/web-filter/profiles">{t("Allow this site")}</Link></Button> : undefined} />
      )}
    </div>
  );
}
