"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Loader2, Play, Square } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PageHeader, fieldClass } from "@/components/crud";
import { IntelTag } from "@/components/IpIntel";
import PolicyTester from "@/components/PolicyTester";
import { useIntel } from "@/lib/intel";
import { Hop, Msg, PortRes, RECORDS, Tool, parsePorts } from "@/lib/diag";
import { SERVICES } from "@/lib/services";
import { useZones, zoneLabel } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

const TABS: { id: Tool | "policy"; title: string; about: string }[] = [
  { id: "ping", title: "Ping", about: "Does the address answer, and how long does it take?" },
  { id: "trace", title: "Traceroute", about: "Which path does the traffic take, and where does it stop or get slow?" },
  { id: "dns", title: "Nslookup (DNS)", about: "Which address does a name have? Compare the answer of different servers." },
  { id: "ports", title: "TCP ports", about: "Does the service accept connections?" },
  { id: "http", title: "Site and certificate", about: "Does the site answer, and is its certificate valid?" },
  { id: "route", title: "Route", about: "Through which interface and gateway would the traffic leave?" },
  { id: "policy", title: "Firewall rule", about: "Would the rules let a machine reach a destination?" },
];
const good = "text-emerald-700 dark:text-emerald-400", poor = "text-rose-700 dark:text-rose-400", so = "text-amber-700 dark:text-amber-400";
const portName = (p: number) => SERVICES.find((s) => s.proto === "TCP" && s.ports.split(",").includes(String(p)))?.name ?? "";
const FORM = { target: "", via: "", count: "4", size: "56", df: false, mode: "icmp", port: "443", type: "A", server: "", other: "", ports: "80,443", tls: true, hport: "", from: "", iif: "" };

export default function DiagnosticsPage() {
  const { t, locale } = useI18n();
  const { zones, name } = useZones();
  const [tool, setTool] = useState<Tool | "policy">("ping");
  const [f, setF] = useState(FORM);
  const [ad, setAd] = useState<string[]>([]);
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const abort = useRef<AbortController | null>(null);
  useEffect(() => {
    const q = new URLSearchParams(window.location.search); const x = TABS.find((y) => y.id === q.get("tool")); if (x) setTool(x.id); const to = q.get("target"); if (to) setF((o) => ({ ...o, target: to }));
    fetch("/intel/settings/dns").then((r) => (r.ok ? r.json() : null)).then((d) => setAd(d?.internal_servers ?? [])).catch(() => {});
    return () => abort.current?.abort();
  }, []);
  const set = (p: Partial<typeof FORM>) => setF({ ...f, ...p });
  const pick = (id: Tool | "policy") => { abort.current?.abort(); setTool(id); setMsgs([]); setError(""); };

  const run = async () => {
    const target = f.target.trim().replace(/^[a-z]+:\/\//i, "").replace(/[/?#].*$/, ""); setError(""); setMsgs([]);
    if (tool === "ports" && !parsePorts(f.ports)) { setError(t("Enter up to 50 ports, such as 80,443 or 8000-8010.")); return; }
    const me = new AbortController(); abort.current = me; setBusy(true);
    try {
      const r = await fetch("/intel/diag", { method: "POST", signal: me.signal, headers: { "Content-Type": "application/json" }, body: JSON.stringify({
        tool, target, via: f.via, count: f.count, size: f.size, df: f.df, mode: f.mode, port: tool === "http" ? f.hport || (f.tls ? 443 : 80) : f.port, type: f.type, server: f.server === "other" ? f.other.trim() : f.server, ports: f.ports, tls: f.tls, from: f.from.trim(), iif: f.iif || zones?.[0]?.iface || "" }) });
      if (!r.ok || !r.body) {
        const e = ((await r.json().catch(() => null)) as { error?: string } | null)?.error ?? "";
        const TXT: Record<string, string> = { "invalid address": "Enter a valid IP or name.", "invalid server": "Enter the IP of the DNS server.", "invalid source": "Enter a valid source IPv4.", busy: "There are already 5 tests running. Wait a moment." };
        throw new Error(TXT[e] ? t(TXT[e]) : e || `HTTP ${r.status}`);
      }
      const rd = r.body.getReader(); const dec = new TextDecoder(); let rest = "";
      for (;;) { const { done, value } = await rd.read(); if (done) break; const p = (rest + dec.decode(value, { stream: true })).split("\n"); rest = p.pop() ?? ""; const add = p.filter(Boolean).map((l) => JSON.parse(l) as Msg); if (add.length) setMsgs((m) => [...m, ...add]); }
    } catch (e) { if (!me.signal.aborted) setError(e instanceof Error ? e.message : String(e)); } finally { if (abort.current === me) setBusy(false); }
  };

  const of = <K extends Msg["k"]>(k: K) => msgs.filter((m): m is Extract<Msg, { k: K }> => m.k === k);
  const hops: Hop[] = of("hop").map((m) => m.hop); const ports: PortRes[] = of("port").map((m) => m.port).sort((a, b) => a.port - b.port);
  const lines = of("line"), res = of("resolved")[0], ping = of("ping")[0], dns = of("dns")[0], web = of("http")[0], route = of("route")[0], err = of("error")[0];
  const intel = useIntel(hops.map((h) => h.host).concat(res ? [res.ip] : []).filter((x) => /^[\d.]+$|:/.test(x)), { locale });
  const ERR: Record<string, string> = { resolve: t("This name was not found in the DNS."), refused: t("The server answered, but refused the connection: nothing listens on this port."), timeout: t("There was no answer in time."), unreachable: t("There is no path to this address."), failed: err?.text === "loopback" ? t("This address is the gateway itself.") : err?.text === "no address" ? t("The chosen interface has no address of this type.") : t("The test failed. {d}", { d: err?.text ?? "" }) };
  const DNS: Record<string, string> = { NOERROR: dns?.answers.length ? t("Found") : t("The name exists, but has no record of this type"), NXDOMAIN: t("This name does not exist, or is blocked by the web filter"), SERVFAIL: t("The server could not resolve it"), REFUSED: t("The server refused to answer") };
  const field = "grid content-start gap-1 text-[13px]"; const sel = `${fieldClass} !h-10`; const tab = TABS.find((x) => x.id === tool) as (typeof TABS)[number];
  const verdict = (tone: string, text: string, more?: string) => <p role="status" className="text-sm"><strong className={tone}>{text}</strong>{more && <span className="mt-0.5 block text-muted-foreground">{more}</span>}</p>;
  const cell = "px-3 py-1.5", num = `${cell} text-right tabular-nums`, head = "px-3 py-2 font-medium";

  return (
    <div className="space-y-5">
      <PageHeader title={t("Diagnostics")} subtitle={t("Network tests that start from this gateway, not from the user's machine. To know whether a rule lets a machine through, use “Firewall rule”.")} />
      <div role="tablist" aria-label={t("Tool")} className="flex flex-wrap gap-1.5">{TABS.map((x) => <button key={x.id} role="tab" aria-selected={tool === x.id} onClick={() => pick(x.id)} className={`min-h-9 rounded-md border px-3 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary ${tool === x.id ? "border-blue-600 bg-blue-600 font-medium text-white" : "border-border hover:bg-muted"}`}>{t(x.title)}</button>)}</div>

      {tool === "policy" ? <PolicyTester /> : (
        <Card className="p-4">
          <p className="mb-3 text-sm text-muted-foreground">{t(tab.about)}</p>
          <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); run(); }}>
            <label className={`${field} min-w-[220px] flex-1`}>{tool === "dns" ? t("Name, or IP for the reverse") : t("IP or name")}<Input autoFocus className="text-base sm:text-sm" placeholder={tool === "dns" || tool === "http" ? "www.gov.br" : "8.8.8.8"} value={f.target} onChange={(e) => set({ target: e.target.value })} /></label>
            {tool === "ping" && <>
              <label className={field}>{t("Packets")}<Input className="w-20 text-base sm:text-sm" inputMode="numeric" value={f.count} onChange={(e) => set({ count: e.target.value.replace(/\D/g, "") })} /></label>
              <label className={field}>{t("Size (bytes)")}<Input className="w-24 text-base sm:text-sm" inputMode="numeric" value={f.size} onChange={(e) => set({ size: e.target.value.replace(/\D/g, "") })} /></label>
              <label className="flex h-10 items-center gap-2 text-[13px]" title={t("With 1472 bytes, it shows whether the path accepts full-size packets (MTU 1500).")}><input type="checkbox" className="h-4 w-4" checked={f.df} onChange={(e) => set({ df: e.target.checked })} />{t("Do not fragment")}</label></>}
            {tool === "trace" && <><label className={field}>{t("Method")}<select className={sel} value={f.mode} onChange={(e) => set({ mode: e.target.value })}><option value="icmp">ICMP</option><option value="udp">UDP</option><option value="tcp">TCP</option></select></label>{f.mode === "tcp" && <label className={field}>{t("Port")}<Input className="w-24 text-base sm:text-sm" inputMode="numeric" value={f.port} onChange={(e) => set({ port: e.target.value.replace(/\D/g, "") })} /></label>}</>}
            {tool === "dns" && <>
              <label className={field}>{t("Type")}<select className={sel} value={f.type} onChange={(e) => set({ type: e.target.value })}>{RECORDS.map((x) => <option key={x}>{x}</option>)}</select></label>
              <label className={field}>{t("Server")}<select className={sel} value={f.server} onChange={(e) => set({ server: e.target.value })}><option value="">{t("The one the gateway uses")}</option><option value="127.0.0.1">{t("Gateway DNS (with the web filter)")}</option>{ad.map((x) => <option key={x} value={x}>{t("Internal")} · {x}</option>)}<option value="1.1.1.1">Cloudflare · 1.1.1.1</option><option value="8.8.8.8">Google · 8.8.8.8</option><option value="other">{t("Other…")}</option></select></label>
              {f.server === "other" && <label className={field}>{t("Server IP")}<Input className="w-40 text-base sm:text-sm" value={f.other} onChange={(e) => set({ other: e.target.value })} /></label>}</>}
            {tool === "ports" && <label className={field}>{t("Ports")}<Input className="w-48 text-base sm:text-sm" placeholder="80,443,3389" value={f.ports} onChange={(e) => set({ ports: e.target.value })} /></label>}
            {tool === "http" && <><label className={field}>{t("Protocol")}<select className={sel} value={f.tls ? "s" : ""} onChange={(e) => set({ tls: !!e.target.value })}><option value="s">HTTPS</option><option value="">HTTP</option></select></label><label className={field}>{t("Port")}<Input className="w-24 text-base sm:text-sm" inputMode="numeric" placeholder={f.tls ? "443" : "80"} value={f.hport} onChange={(e) => set({ hport: e.target.value.replace(/\D/g, "") })} /></label></>}
            {tool === "route" && <><label className={field}>{t("Coming from (optional)")}<Input className="w-44 text-base sm:text-sm" placeholder="10.0.3.50" value={f.from} onChange={(e) => set({ from: e.target.value })} /></label>{f.from.trim() && <label className={field}>{t("Enters through")}<select className={sel} value={f.iif || zones?.[0]?.iface || ""} onChange={(e) => set({ iif: e.target.value })}>{zones?.map((z) => <option key={z.iface} value={z.iface}>{zoneLabel(z)}</option>)}</select></label>}</>}
            {(tool === "ping" || tool === "trace" || tool === "ports" || tool === "http") && <label className={field}>{t("Leave through")}<select className={sel} value={f.via} onChange={(e) => set({ via: e.target.value })}><option value="">{t("Automatic (by the route)")}</option>{zones?.map((z) => <option key={z.iface} value={z.iface}>{zoneLabel(z)}</option>)}</select></label>}
            {busy ? <Button type="button" variant="outline" onClick={() => { abort.current?.abort(); setBusy(false); }}><Square className="mr-2 h-3.5 w-3.5" />{t("Stop")}</Button> : <Button type="submit" disabled={!f.target.trim()}><Play className="mr-2 h-3.5 w-3.5" />{t("Test")}</Button>}
          </form>
          {error && <p role="alert" className="mt-3 text-sm text-rose-600 dark:text-rose-400">{error}</p>}
        </Card>)}

      {tool !== "policy" && (busy || msgs.length > 0) && (
        <Card className="space-y-4 p-4">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <h2 className="text-sm font-semibold">{t("Result")}</h2>
            {res && <span className="text-[13px] text-muted-foreground">{res.name} → <span className="font-mono">{res.ip}</span><IntelTag intel={intel[res.ip]} /></span>}
            {busy && <span className="flex items-center gap-2 text-[13px] text-muted-foreground"><Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />{tool === "trace" ? t("Tracing the path, may take up to a minute…") : t("Testing…")}</span>}
          </div>
          {err && verdict(poor, ERR[err.code])}
          {ping && (ping.received === 0 ? verdict(poor, t("No answer"), t("It may be off, blocked by a firewall, or simply not answer pings, as many Windows machines do. Test a TCP port to be sure."))
            : verdict(ping.received < ping.sent ? so : good, ping.received < ping.sent ? t("Answers, but {n} of {m} packets were lost", { n: ping.sent - ping.received, m: ping.sent }) : t("Answers normally"), ping.avg !== undefined ? t("Average {a} ms, from {b} to {c} ms", { a: ping.avg, b: ping.min ?? 0, c: ping.max ?? 0 }) : undefined))}
          {route && verdict(good, `${t("Leaves through")} ${name(route.dev)}`, [route.gateway ? `${t("Gateway")} ${route.gateway}` : t("Directly connected network, without another router"), route.source ? `${t("Source address")} ${route.source}` : ""].filter(Boolean).join(" · "))}
          {dns && <>{verdict(dns.status === "NOERROR" && dns.answers.length ? good : so, DNS[dns.status] ?? dns.status, t("Answered by {s} in {n} ms", { s: dns.server, n: dns.ms }))}
            {dns.answers.length > 0 && <div className="overflow-x-auto"><table className="w-full min-w-[480px] text-[13px]"><thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className={head}>{t("Name")}</th><th className={head}>{t("Type")}</th><th className={head}>{t("Value")}</th><th className={`${head} text-right`}>TTL</th></tr></thead><tbody className="divide-y divide-border">{dns.answers.map((a, i) => <tr key={i}><td className={cell}>{a.name}</td><td className={cell}>{a.type}</td><td className={`${cell} break-all font-mono`}>{a.data}</td><td className={num}>{a.ttl}</td></tr>)}</tbody></table></div>}</>}
          {web && <>{verdict(web.status < 400 ? good : so, t("Answered with HTTP {n} in {m} ms", { n: web.status, m: web.ms }), [web.location ? `${t("Redirects to")} ${web.location}` : "", web.server ? `${t("Server")}: ${web.server}` : ""].filter(Boolean).join(" · "))}
            {web.cert && verdict(web.cert.trusted && web.cert.days > 15 ? good : web.cert.trusted ? so : poor, web.cert.trusted ? t("Valid certificate, expires in {n} days", { n: web.cert.days }) : web.cert.days < 0 ? t("Expired certificate") : t("Certificate not trusted ({r})", { r: web.cert.reason ?? "" }), `${web.cert.subject} · ${t("Issued by")} ${web.cert.issuer} · ${t("until")} ${new Date(web.cert.until).toLocaleDateString(locale)}`)}</>}
          {ports.length > 0 && <div className="overflow-x-auto"><table className="w-full min-w-[420px] text-[13px]"><thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className={head}>{t("Port")}</th><th className={head}>{t("Result")}</th><th className={head}>{t("What it means")}</th><th className={`${head} text-right`}>ms</th></tr></thead>
            <tbody className="divide-y divide-border">{ports.map((p) => <tr key={p.port}><td className={`${cell} tabular-nums`}>{p.port} <span className="text-muted-foreground">{portName(p.port)}</span></td><td className={`${cell} font-medium ${p.state === "open" ? good : p.state === "refused" ? so : poor}`}>{t({ open: "Open", refused: "Closed", silent: "No answer", unreachable: "Unreachable" }[p.state])}</td><td className={`${cell} text-muted-foreground`}>{t({ open: "The service accepts connections.", refused: "The machine is on, but nothing listens on this port.", silent: "Off, or a firewall discards the traffic.", unreachable: "There is no path to this address." }[p.state])}</td><td className={num}>{p.ms}</td></tr>)}</tbody></table></div>}
          {hops.length > 0 && <>
            <div className="overflow-x-auto"><table className="w-full min-w-[620px] text-[13px]"><thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className={head}>{t("Hop")}</th><th className={head}>{t("Address")}</th><th className={`${head} text-right`}>{t("Loss")}</th><th className={`${head} text-right`}>{t("Average (ms)")}</th><th className={`${head} text-right`}>{t("Worst (ms)")}</th></tr></thead>
              <tbody className="divide-y divide-border">{hops.map((h) => { const quiet = h.host === "???"; return <tr key={h.n}><td className={`${cell} tabular-nums`}>{h.n}</td><td className={cell}>{quiet ? <span className="text-muted-foreground">{t("does not identify itself")}</span> : <><span className="font-mono">{h.host}</span><IntelTag intel={intel[h.host]} /></>}</td><td className={num}>{quiet ? "—" : `${Math.round(h.loss)}%`}</td><td className={num}>{quiet ? "—" : h.avg.toFixed(1)}</td><td className={num}>{quiet ? "—" : h.worst.toFixed(1)}</td></tr>; })}</tbody></table></div>
            <p className="text-[13px] text-muted-foreground">{t("A hop in the middle that loses packets or does not identify itself is common and harmless when the next ones answer. What counts is the last one.")}</p></>}
          {lines.length > 0 && <details open={tool === "ping"}><summary className="cursor-pointer text-[13px] text-muted-foreground">{t("Command output")}</summary><pre className="mt-2 max-h-80 overflow-auto rounded-md bg-muted p-3 text-xs">{lines.map((l) => l.text).join("\n")}</pre></details>}
        </Card>)}
      <p className="text-[13px] text-muted-foreground">{t("Need to see what a machine is really doing?")} <Link className="underline underline-offset-2" href="/logs?module=firewall">{t("Open the log viewer")}</Link></p>
    </div>
  );
}
