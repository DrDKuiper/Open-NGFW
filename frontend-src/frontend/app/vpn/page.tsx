"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Download, Plus } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Alerts, DeleteButton, PageHeader, SwitchButton, fieldClass } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { errText } from "@/lib/engines";
import { size, useStats } from "@/lib/stats";
import { NAME, Peer, Vpn } from "@/lib/vpn";
import { loadZones } from "@/lib/policy";
import { useI18n } from "@/lib/i18n";

const TABS = [["wireguard", "WireGuard"], ["openvpn", "VPN SSL (OpenVPN)"], ["tailscale", "Tailscale"]] as const;
type Tab = (typeof TABS)[number][0];
type Made = { name: string; ip: string; conf: string; qr: string | null; renewed?: boolean };
const text = "text-base sm:text-sm";
const th = "px-3 py-2 font-medium first:pl-4", td = "px-3 py-2.5 first:pl-4";

export default function VpnPage() {
  const { t, locale } = useI18n();
  const [tab, setTab] = useState<Tab>("wireguard");
  const [v, setV] = useState<(Vpn & { wg_pubkey: string | null }) | null>(null);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [wanIp, setWanIp] = useState("");
  useEffect(() => { loadZones().then((z) => setWanIp(z.find((x) => x.uplink)?.ipv4[0]?.split("/")[0] ?? "")).catch(() => {}); }, []);
  const [made, setMade] = useState<Made | null>(null);
  const [renew, setRenew] = useState("");
  const [site, setSite] = useState<{ name: string; pubkey: string; ip: string; networks: string; endpoint: string } | null>(null);
  const { stats } = useStats();
  const { busy, note, apply } = useApply("vpn-apply");
  const load = useCallback(async () => { try { const r = await fetch("/intel/vpn", { cache: "no-store" }); if (!r.ok) throw new Error(`HTTP ${r.status}`); setV(await r.json()); setError(""); } catch (e) { setError(errText(e)); } }, []);
  useEffect(() => { load(); }, [load]);
  if (!v) return <div className="space-y-5"><PageHeader title={t("VPN")} /><Alerts error={error} /></div>;
  const w = v.wireguard, o = v.openvpn, ts = v.tailscale, live = stats?.vpn.tailscale;
  const save = async (next: Vpn = v) => { const ok = await apply(() => putJson("/intel/vpn", next)); await load(); return ok; };
  const setW = (p: Partial<typeof w>) => setV({ ...v, wireguard: { ...w, ...p } }), setO = (p: Partial<typeof o>) => setV({ ...v, openvpn: { ...o, ...p } }), setT = (p: Partial<typeof ts>) => setV({ ...v, tailscale: { ...ts, ...p } });

  const issue = async (client: string, again = false) => {
    setError("");
    const r = await fetch("/intel/vpn/peer", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: client, renew: again }) });
    const d = await r.json().catch(() => null);
    if (!r.ok) { setError(t(d?.error ?? `HTTP ${r.status}`)); return; }
    setMade({ ...d, renewed: again }); if (!again) setName(""); await apply(); await load();
  };
  const download = (m: Made) => { const url = URL.createObjectURL(new Blob([m.conf], { type: "text/plain" })); const a = document.createElement("a"); a.href = url; a.download = `${m.name}.conf`; a.click(); URL.revokeObjectURL(url); };
  const peers = (next: Peer[]) => save({ ...v, wireguard: { ...w, peers: next } });
  const users = (next: typeof o.users) => save({ ...v, openvpn: { ...o, users: next } });
  const common = (c: typeof w | typeof o, set: (p: Record<string, unknown>) => void, ports: React.ReactNode) => (
    <>
      <FormRow label={t("Public address")} htmlFor="v-ep" hint={t("Name or IP that machines outside the network use to reach this gateway. If the internet arrives through another router, it must forward the port below to {ip}.", { ip: wanIp || "WAN" })}><Input id="v-ep" className={text} placeholder="vpn.exemplo.com.br" value={c.endpoint} onChange={(e) => set({ endpoint: e.target.value })} /></FormRow>
      {ports}
      <FormRow label={t("VPN network")} htmlFor="v-net" hint={t("Addresses handed to the clients. It cannot overlap a network already in use.")}><Input id="v-net" className={text} value={c.network} onChange={(e) => set({ network: e.target.value })} /></FormRow>
      <FormRow label={t("Access")}><div className="space-y-2 sm:pt-2"><label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={c.allow_lan} onChange={(e) => set({ allow_lan: e.target.checked })} />{t("Clients reach the internal network")}</label><label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={c.allow_internet} onChange={(e) => set({ allow_internet: e.target.checked })} />{t("Clients' internet goes through this gateway")}</label></div></FormRow>
    </>
  );
  const foot = <div className="flex flex-wrap items-center gap-3 border-t border-border px-5 py-3"><Button disabled={busy} onClick={() => save()}>{t("Save and apply")}</Button>{note}</div>;
  const on = (enabled: boolean, set: (b: boolean) => void, label: string) => <FormRow label={t("Status")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={enabled} onChange={(e) => set(e.target.checked)} />{t(label)}</label></FormRow>;

  return (
    <div className="space-y-5">
      <PageHeader title={t("VPN")} subtitle={t("Access to the internal network from outside, and links between sites.")} />
      <Alerts error={error} />
      <div className="flex flex-wrap gap-1" role="tablist" aria-label={t("VPN type")}>{TABS.map(([k, l]) => <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)} className={`flex items-center gap-2 rounded-full px-3.5 py-1.5 text-[13px] font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary ${tab === k ? "bg-blue-600 text-white" : "text-blue-700 hover:bg-accent dark:text-blue-300"}`}><span className={`h-2 w-2 rounded-full ${v[k].enabled ? "bg-emerald-400" : "bg-slate-400"}`} aria-hidden="true" />{l}<span className="sr-only">{v[k].enabled ? t("on") : t("off")}</span></button>)}</div>

      {tab === "wireguard" && <>
        <Card><FormSection title={t("Server")}>{on(w.enabled, (b) => setW({ enabled: b }), "WireGuard enabled")}
          {common(w, setW, <FormRow label={t("UDP port")} htmlFor="v-p"><Input id="v-p" className={`${text} max-w-32`} inputMode="numeric" value={String(w.port)} onChange={(e) => setW({ port: Number(e.target.value.replace(/\D/g, "")) })} /></FormRow>)}
          {v.wg_pubkey && <FormRow label={t("Public key of the gateway")}><p className="break-all font-mono text-xs sm:pt-2.5">{v.wg_pubkey}</p></FormRow>}</FormSection>{foot}</Card>
        <Card className="relative overflow-x-auto">
          <div className="flex flex-wrap items-center justify-between gap-3 p-4"><h2 className="text-sm font-semibold">{t("Clients and sites")}</h2>
            <div className="flex flex-wrap gap-2"><form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); issue(name.trim()); }}><Input className={`${text} h-9 w-52 max-w-full`} placeholder={t("Name, e.g. notebook-ana")} aria-label={t("Client name")} value={name} onChange={(e) => setName(e.target.value)} /><Button size="sm" type="submit" disabled={busy || !NAME.test(name.trim()) || !w.enabled}><Plus className="mr-1.5 h-3.5 w-3.5" />{t("New client")}</Button></form><Button size="sm" variant="outline" onClick={() => setSite({ name: "", pubkey: "", ip: "", networks: "", endpoint: "" })}>{t("Link another site")}</Button></div></div>
          {!w.enabled && <p className="px-4 pb-3 text-[13px] text-muted-foreground">{t("Turn on WireGuard and save before creating clients.")}</p>}
          <table className="w-full min-w-[760px] text-sm"><thead><tr className="border-y border-border bg-muted/50 text-left text-xs text-muted-foreground"><th className={th}>{t("Name")}</th><th className={th}>{t("Address")}</th><th className={th}>{t("Connection")}</th><th className={th}>{t("Traffic")}</th><th className={th}>{t("Enabled")}</th><th className={th}><span className="sr-only">{t("Actions")}</span></th></tr></thead>
            <tbody className="divide-y divide-border">{w.peers.map((p) => { const s = stats?.vpn.wireguard[p.pubkey]; const alive = !!s?.handshake && Date.now() / 1000 - s.handshake < 180; return <tr key={p.name}><td className={`${td} font-medium`}>{p.name}<span className="block text-xs font-normal text-muted-foreground">{p.type === "site" ? t("Site: {n}", { n: p.networks.join(", ") }) : t("Client")}</span></td><td className={`${td} tabular-nums`}>{p.ip}</td><td className={td}><span className="flex items-center gap-1.5"><span className={`h-2 w-2 rounded-full ${alive ? "bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" />{alive ? t("Connected") : s?.handshake ? t("Last seen {when}", { when: new Date(s.handshake * 1000).toLocaleString(locale) }) : t("Never connected")}</span>{alive && <span className="block text-xs text-muted-foreground">{s?.endpoint}</span>}</td><td className={`${td} tabular-nums`}>{s ? `↓ ${size(s.tx)} ↑ ${size(s.rx)}` : "—"}</td><td className={td}><SwitchButton on={p.enabled} label={`${t("Enabled")}: ${p.name}`} disabled={busy} onClick={() => peers(w.peers.map((x) => (x === p ? { ...x, enabled: !x.enabled } : x)))} /></td><td className={`${td} whitespace-nowrap text-right`}>{p.type === "client" && <Button size="sm" variant="outline" className="mr-2" disabled={busy || !w.enabled} aria-label={`${t("New .conf")}: ${p.name}`} onClick={() => setRenew(p.name)}><Download className="mr-1.5 h-3.5 w-3.5" />.conf</Button>}<DeleteButton label={p.name} busy={busy} onConfirm={() => peers(w.peers.filter((x) => x !== p))} /></td></tr>; })}</tbody></table>
          {w.peers.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{t("No client yet.")}</p>}
        </Card>
      </>}

      {tab === "openvpn" && <>
        <Card><FormSection title={t("Server")}>{on(o.enabled, (b) => setO({ enabled: b }), "SSL VPN enabled")}
          {common(o, setO, <FormRow label={t("Port")} htmlFor="v-op" hint={t("TCP 443 passes through almost any network, but is slower. It only works on the WAN interface.")}><div className="flex gap-2"><Input id="v-op" className={`${text} max-w-32`} inputMode="numeric" value={String(o.port)} onChange={(e) => setO({ port: Number(e.target.value.replace(/\D/g, "")) })} /><select className={`${fieldClass} !h-10 !w-auto`} aria-label={t("Protocol")} value={o.proto} onChange={(e) => setO({ proto: e.target.value as "udp" | "tcp" })}><option value="udp">UDP</option><option value="tcp">TCP</option></select></div></FormRow>)}</FormSection>{foot}</Card>
        <Card className="relative overflow-x-auto">
          <div className="flex flex-wrap items-center justify-between gap-3 p-4"><div><h2 className="text-sm font-semibold">{t("Users")}</h2><p className="mt-0.5 text-[13px] text-muted-foreground">{t("Each user downloads a profile with their own certificate, for the OpenVPN Connect app.")}</p></div>
            <form className="flex flex-wrap gap-2" onSubmit={async (e) => { e.preventDefault(); const n = name.trim(); if (o.users.some((u) => u.name === n)) { setError(t("This name is already in use.")); return; } setName(""); await users([...o.users, { name: n, enabled: true }]); }}><Input className={`${text} h-9 w-52 max-w-full`} placeholder={t("User name")} aria-label={t("User name")} value={name} onChange={(e) => setName(e.target.value)} /><Button size="sm" type="submit" disabled={busy || !NAME.test(name.trim())}><Plus className="mr-1.5 h-3.5 w-3.5" />{t("New user")}</Button></form></div>
          <table className="w-full min-w-[680px] text-sm"><thead><tr className="border-y border-border bg-muted/50 text-left text-xs text-muted-foreground"><th className={th}>{t("Name")}</th><th className={th}>{t("Connection")}</th><th className={th}>{t("Traffic")}</th><th className={th}>{t("Enabled")}</th><th className={th}>{t("Profile")}</th><th className={th}><span className="sr-only">{t("Actions")}</span></th></tr></thead>
            <tbody className="divide-y divide-border">{o.users.map((u) => { const s = stats?.vpn.openvpn.find((x) => x.name === u.name); return <tr key={u.name}><td className={`${td} font-medium`}>{u.name}</td><td className={td}><span className="flex items-center gap-1.5"><span className={`h-2 w-2 rounded-full ${s ? "bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" />{s ? t("Connected since {when}", { when: new Date(s.since * 1000).toLocaleString(locale) }) : t("Disconnected")}</span>{s && <span className="block text-xs text-muted-foreground">{s.ip} · {s.endpoint.replace(/^\w+:/, "")}</span>}</td><td className={`${td} tabular-nums`}>{s ? `↓ ${size(s.tx)} ↑ ${size(s.rx)}` : "—"}</td><td className={td}><SwitchButton on={u.enabled} label={`${t("Enabled")}: ${u.name}`} disabled={busy} onClick={() => users(o.users.map((x) => (x === u ? { ...x, enabled: !x.enabled } : x)))} /></td><td className={td}>{o.enabled ? <Button size="sm" variant="outline" asChild><a href={`/intel/vpn/profile?name=${encodeURIComponent(u.name)}`} download><Download className="mr-1.5 h-3.5 w-3.5" />.ovpn</a></Button> : "—"}</td><td className={`${td} text-right`}><DeleteButton label={u.name} busy={busy} onConfirm={() => users(o.users.filter((x) => x !== u))} /></td></tr>; })}</tbody></table>
          {o.users.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{t("No user yet.")}</p>}
        </Card>
      </>}

      {tab === "tailscale" && <>
        <Card><FormSection title="Tailscale">
          <p className="max-w-3xl px-5 pb-2 text-[13px] text-muted-foreground">{t("Works without opening ports, because each machine connects out. The control is done by the Tailscale company: your account there decides who enters the network. The first activation installs the program on the gateway.")}</p>
          {on(ts.enabled, (b) => setT({ enabled: b }), "Tailscale enabled")}
          <FormRow label={t("Networks to share")} htmlFor="v-r" hint={t("One or more, separated by commas. After connecting, approve them in the Tailscale console.")}><Input id="v-r" className={text} placeholder="10.0.0.0/16" value={ts.routes.join(", ")} onChange={(e) => setT({ routes: e.target.value.split(",").map((x) => x.trimStart()) })} /></FormRow>
          <FormRow label={t("Internet exit")}><label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={ts.exit_node} onChange={(e) => setT({ exit_node: e.target.checked })} />{t("Offer this gateway as an internet exit")}</label></FormRow>
          {live && <FormRow label={t("Connection")}><div className="text-sm sm:pt-2">{live.auth_url ? <><p>{t("Waiting for you to link this gateway to your account.")}</p><Button size="sm" className="mt-2" asChild><a href={/^https:\/\/login\.tailscale\.com\//.test(live.auth_url) ? live.auth_url : "#"} target="_blank" rel="noopener noreferrer">{t("Sign in to Tailscale")}</a></Button></> : <p className="flex items-center gap-1.5"><span className={`h-2 w-2 rounded-full ${live.state === "Running" ? "bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" />{live.state === "Running" ? `${t("Connected")} · ${live.name} · ${live.ips[0] ?? ""}` : t("Disconnected")}</p>}</div></FormRow>}
        </FormSection>{foot}</Card>
        {!!live?.peers.length && <Card className="relative overflow-x-auto"><h2 className="p-4 text-sm font-semibold">{t("Machines on the network")}</h2><table className="w-full min-w-[560px] text-sm"><thead><tr className="border-y border-border bg-muted/50 text-left text-xs text-muted-foreground"><th className={th}>{t("Name")}</th><th className={th}>{t("Address")}</th><th className={th}>{t("System")}</th><th className={th}>{t("Connection")}</th><th className={th}>{t("Traffic")}</th></tr></thead><tbody className="divide-y divide-border">{live.peers.map((p) => <tr key={p.ip}><td className={`${td} font-medium`}>{p.name}</td><td className={`${td} tabular-nums`}>{p.ip}</td><td className={td}>{p.os}</td><td className={td}>{p.online ? t("Online") : t("Offline")}</td><td className={`${td} tabular-nums`}>↓ {size(p.rx)} ↑ {size(p.tx)}</td></tr>)}</tbody></table></Card>}
      </>}
      <p className="text-[13px] text-muted-foreground">{t("The VPN depends on the gateway being on in")} <Link href="/firewall/rules" className="text-blue-700 underline underline-offset-2 dark:text-blue-300">{t("Rules and policies")}</Link>.</p>

      <Dialog open={!!renew} onOpenChange={(x) => !x && setRenew("")}><DialogContent>
        <DialogHeader><DialogTitle>{t("New file for {n}", { n: renew })}</DialogTitle></DialogHeader>
        <p className="text-sm text-muted-foreground">{t("The gateway does not keep the private key, so new keys are made. The previous file and QR code stop working.")}</p>
        <Button disabled={busy} onClick={() => { const n = renew; setRenew(""); issue(n, true); }}>{t("Generate new file")}</Button></DialogContent></Dialog>

      <Dialog open={!!made} onOpenChange={(x) => !x && setMade(null)}><DialogContent className="max-h-[90vh] overflow-y-auto">{made && <>
        <DialogHeader><DialogTitle>{t(made.renewed ? "New file for {n}" : "Client {n} created", { n: made.name })}</DialogTitle></DialogHeader>
        <p className="text-sm font-medium text-amber-800 dark:text-amber-300">{t("Save it now: the private key is not kept on the gateway and this screen will not appear again.")}</p>
        {made.qr && <div className="mx-auto w-60 rounded bg-white p-2" role="img" aria-label={t("QR code with the configuration")}><img className="h-auto w-full" alt={t("QR code with the configuration")} src={`data:image/svg+xml;base64,${btoa(unescape(encodeURIComponent(made.qr)))}`} /></div>}
        <p className="text-[13px] text-muted-foreground">{t("On a phone, open the WireGuard app and scan the code. On a computer, import the file.")}</p>
        <Button onClick={() => download(made)}><Download className="mr-2 h-4 w-4" />{t("Download {f}", { f: `${made.name}.conf` })}</Button></>}</DialogContent></Dialog>

      <Dialog open={!!site} onOpenChange={(x) => !x && setSite(null)}><DialogContent className="max-h-[90vh] overflow-y-auto">{site && <form className="space-y-3" onSubmit={async (e) => { e.preventDefault(); const p: Peer = { name: site.name.trim(), type: "site", pubkey: site.pubkey.trim(), ip: site.ip.trim(), networks: site.networks.split(",").map((x) => x.trim()).filter(Boolean), endpoint: site.endpoint.trim(), enabled: true }; const old = w.peers; setSite(null); if (!(await peers([...old, p]))) await putJson("/intel/vpn", { ...v, wireguard: { ...w, peers: old } }).then(load).catch(() => {}); }}>
        <DialogHeader><DialogTitle>{t("Link another site")}</DialogTitle></DialogHeader><p className="text-[13px] text-muted-foreground">{t("The other side needs a WireGuard device with the public key of this gateway.")}</p>
        {([["name", "Name", "filial-centro"], ["pubkey", "Public key of the other side", ""], ["ip", "Address of the other side in the VPN", w.network.replace(/\d+\/\d+$/, "10")], ["networks", "Networks behind it", "192.168.50.0/24"], ["endpoint", "Address and port of the other side (optional)", "200.0.0.1:51820"]] as const).map(([k, l, ph]) => <label key={k} className="grid gap-1 text-[13px]">{t(l)}<Input className={text} placeholder={ph} value={site[k]} onChange={(e) => setSite({ ...site, [k]: e.target.value })} /></label>)}
        <Button type="submit" disabled={!NAME.test(site.name.trim()) || !site.pubkey.trim() || !site.ip.trim() || !site.networks.trim()}>{t("Save and apply")}</Button></form>}</DialogContent></Dialog>
    </div>
  );
}
