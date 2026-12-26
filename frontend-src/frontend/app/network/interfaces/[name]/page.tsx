"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ExternalLink, Shield } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { FormRow as Row } from "@/components/FormRow";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { Fam, Mode, Nic, Reg, Sys, bits, kindLabel, loadInterfaces, maskOf } from "@/lib/interfaces";
import { Stats, size } from "@/lib/stats";
import { BUILTIN, ZoneDef, loadZoneDefs } from "@/lib/zones";
import { useI18n } from "@/lib/i18n";

type Side = { mode: Mode; ip: string; prefix: string; gateway: string; dns: string };
type Form = { alias: string; role: string; v4: Side; v6: Side; down: string; up: string };
type VpnCfg = {
  wireguard?: { enabled?: boolean; port?: number; network?: string; endpoint?: string; peers?: { name: string; pubkey: string; ip: string; enabled?: boolean }[] };
  openvpn?: { enabled?: boolean; port?: number; proto?: string; network?: string };
  wg_pubkey?: string | null;
};
type Sample = { time: string; rx: number; tx: number };

const blank = (v: string) => (v.trim() ? v.trim() : null);
const side = (saved: Fam | null | undefined, live: string, gateway: string | null, prefix: string): Side => {
  const [ip, p] = (saved?.address || live).split("/");
  return { mode: saved?.mode ?? "keep", ip: ip ?? "", prefix: p ?? prefix, gateway: saved ? saved.gateway : gateway ?? "", dns: saved?.dns ?? "" };
};
const fam = (s: Side): Fam | null => (s.mode === "keep" ? null : { mode: s.mode, address: s.mode === "static" ? `${s.ip.trim()}/${s.prefix.trim()}` : "", gateway: s.mode === "static" ? s.gateway : "", dns: s.mode === "off" ? "" : s.dns });

export default function InterfacePage() {
  const { t, locale } = useI18n();
  const router = useRouter();
  const name = decodeURIComponent(String(useParams().name));
  const [sys, setSys] = useState<Sys | null>(null);
  const [nic, setNic] = useState<Nic | null>(null);
  const [reg, setReg] = useState<Reg | undefined>();
  const [form, setForm] = useState<Form | null>(null);
  const [error, setError] = useState("");
  const [defs, setDefs] = useState<ZoneDef[]>(BUILTIN);
  const [saving, setSaving] = useState(false);

  // monitoramento em tempo real para interfaces virtuais de VPN (ex.: gk-wg0)
  const [stats, setStats] = useState<Stats | null>(null);
  const [vpnCfg, setVpnCfg] = useState<VpnCfg | null>(null);
  const [samples, setSamples] = useState<Sample[]>([]);
  const prevRef = useRef<{ rx: number; tx: number; at: number } | null>(null);

  useEffect(() => { loadZoneDefs().then(setDefs).catch(() => {}); }, []);

  useEffect(() => {
    loadInterfaces().then(({ sys: s, regs }) => {
      const n = s.interfaces.find((x) => x.name === name);
      if (!n) { setError(t("This interface does not exist on the machine.")); return; }
      const r = regs.find((x) => x.name === name);
      setSys(s); setNic(n); setReg(r);
      prevRef.current = { rx: n.rx, tx: n.tx, at: Date.now() };
      setForm({
        alias: r?.alias ?? "", role: r?.role ?? (n.kind === "vpn" ? "VPN" : "LAN"),
        v4: side(n.saved?.ipv4, n.ipv4[0] ?? "", n.gateway, "24"), v6: side(n.saved?.ipv6, n.ipv6.find((a) => !a.startsWith("fe80")) ?? "", n.gateway6, "64"),
        down: n.saved?.bandwidth_down ? String(n.saved.bandwidth_down) : "", up: n.saved?.bandwidth_up ? String(n.saved.bandwidth_up) : "",
      });
    }).catch((e) => setError(errText(e)));
    // carrega uma vez: recarregar apagaria o que está sendo digitado
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [name]);

  // polling de telemetria a cada 3 s quando é interface virtual VPN
  useEffect(() => {
    if (nic?.kind !== "vpn") return;
    let alive = true;
    const poll = async () => {
      try {
        const [ifRes, stRes, vpRes] = await Promise.all([
          fetch("/intel/interfaces", { cache: "no-store" }),
          fetch("/intel/stats", { cache: "no-store" }),
          fetch("/intel/vpn", { cache: "no-store" }),
        ]);
        if (!alive) return;
        if (ifRes.ok) {
          const sj = (await ifRes.json()) as Sys;
          const live = sj.interfaces.find((x) => x.name === name);
          if (live) {
            setNic(live);
            const now = Date.now();
            const p = prevRef.current;
            if (p && now > p.at) {
              const dt = now - p.at;
              const rxKbps = (Math.max(0, live.rx - p.rx) * 8) / dt;
              const txKbps = (Math.max(0, live.tx - p.tx) * 8) / dt;
              setSamples((old) => [
                ...old.slice(-39),
                { time: new Date(now).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" }), rx: Number(rxKbps.toFixed(1)), tx: Number(txKbps.toFixed(1)) },
              ]);
            }
            prevRef.current = { rx: live.rx, tx: live.tx, at: now };
          }
        }
        if (stRes.ok) setStats(await stRes.json());
        if (vpRes.ok) setVpnCfg(await vpRes.json());
      } catch {
        // ignora falha momentânea de polling
      }
    };
    poll();
    const id = setInterval(poll, 3000);
    return () => { alive = false; clearInterval(id); };
  }, [nic?.kind, name, locale]);

  const save = async () => {
    if (!nic || !form) return;
    setError("");
    const isVpn = nic.kind === "vpn";
    if (!isVpn && ((form.v4.mode === "static" && !form.v4.ip.trim()) || (form.v6.mode === "static" && !form.v6.ip.trim()))) {
      setError(t("Enter the IP address, or choose another assignment."));
      return;
    }
    setSaving(true);
    const ipv4 = isVpn ? null : fam(form.v4);
    const ipv6 = isVpn ? null : fam(form.v6);
    const fixed = !isVpn && ipv4?.mode === "static";
    const [curIp, curPref] = (nic.ipv4[0] ?? "").split("/");
    try {
      const res = await fetch("/intel/interfaces", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, ipv4, ipv6, bandwidth_down: Number(form.down) || null, bandwidth_up: Number(form.up) || null }) });
      if (!res.ok) throw new Error((await res.json().catch(() => null))?.error ?? `HTTP ${res.status}`);
      await http(reg ? `/network/interfaces/${reg.id}` : "/network/interfaces", { method: reg ? "PUT" : "POST", body: JSON.stringify({
        ...reg, name, alias: blank(form.alias), role: form.role,
        // nunca "physical": o backend apaga cadastros "physical" sem endereço
        interface_type: isVpn || nic.kind === "physical" ? (isVpn ? "virtual" : "ethernet") : nic.kind,
        addressing_mode: ipv4?.mode === "dhcp" ? "DHCP" : "Manual",
        status: nic.carrier ? "Connected" : "Disconnected",
        manual_ip: isVpn ? ((reg?.manual_ip as string | null) ?? curIp ?? null) : (fixed ? form.v4.ip.trim() : null),
        manual_netmask: isVpn ? ((reg?.manual_netmask as string | null) ?? (curPref ? maskOf(Number(curPref)) : null)) : (fixed ? maskOf(Number(form.v4.prefix)) : null),
        manual_gateway: isVpn ? null : (fixed ? blank(form.v4.gateway) : null),
        manual_dns: isVpn ? null : (fixed ? blank(form.v4.dns.split(/[\s,;]+/)[0] ?? "") : null),
      }) });
      router.push("/network/interfaces?saved=1");
    } catch (e) { setError(errText(e)); setSaving(false); }
  };

  const section = (k: "v4" | "v6") => {
    if (!form || !nic) return null;
    const f = form[k]; const v4 = k === "v4";
    const set = (p: Partial<Side>) => setForm({ ...form, [k]: { ...f, ...p } });
    const modes: [Mode, string][] = [["keep", t("Do not change")], ["static", t("Static")], ["dhcp", v4 ? "DHCP" : "DHCPv6"]];
    if (!v4) modes.push(["auto", t("Automatic (SLAAC)")]);
    if (!v4 || !nic.management) modes.push(["off", t("Disabled")]);
    return (
      <section aria-labelledby={`${k}-h`} className="border-t border-border py-3">
        <h2 id={`${k}-h`} className="px-5 pb-1 text-sm font-semibold">{v4 ? t("IPv4 configuration") : t("IPv6 configuration")}</h2>
        <Row label={t("IP assignment")}>
          <div role="radiogroup" aria-labelledby={`${k}-h`} className="flex flex-wrap gap-x-5 gap-y-2 sm:pt-2">
            {modes.map(([v, l]) => <label key={v} className="flex items-center gap-2 text-sm"><input type="radio" className="h-4 w-4 accent-blue-600" name={`${k}-mode`} checked={f.mode === v} onChange={() => set({ mode: v })} />{l}</label>)}
          </div>
        </Row>
        {f.mode === "keep" && <Row label={t("Current address")}><p className="text-sm sm:pt-2">{(v4 ? nic.ipv4 : nic.ipv6.filter((a) => !a.startsWith("fe80"))).join(", ") || t("no address")} · {(v4 ? nic.gateway : nic.gateway6) ? `gateway ${v4 ? nic.gateway : nic.gateway6}` : t("no gateway")}</p></Row>}
        {f.mode === "static" && (
          <>
            <Row label={v4 ? t("IPv4 / netmask") : t("IPv6 / prefix")} htmlFor={`${k}-ip`}>
              <div className="grid grid-cols-[minmax(0,1fr)_auto] gap-2">
                <Input id={`${k}-ip`} className="text-base sm:text-sm" placeholder={v4 ? "192.168.10.1" : "fd00:10::1"} value={f.ip} onChange={(e) => set({ ip: e.target.value })} />
                {v4 ? <select className={`${fieldClass} !w-auto`} aria-label={t("Netmask")} value={f.prefix} onChange={(e) => set({ prefix: e.target.value })}>{Array.from({ length: 25 }, (_, i) => 32 - i).map((p) => <option key={p} value={p}>/{p} ({maskOf(p)})</option>)}</select>
                  : <Input className="w-20 text-base sm:text-sm" aria-label={t("Prefix")} inputMode="numeric" value={f.prefix} onChange={(e) => set({ prefix: e.target.value.replace(/\D/g, "").slice(0, 3) })} />}
              </div>
            </Row>
            <Row label={t("Gateway IP")} htmlFor={`${k}-gw`} hint={t("Leave the gateway empty on LAN interfaces. Only the interface with the internet link needs one; if both have it, the management interface is used first.")}>
              <Input id={`${k}-gw`} className="text-base sm:text-sm" value={f.gateway} onChange={(e) => set({ gateway: e.target.value })} />
            </Row>
          </>
        )}
        {(f.mode === "static" || f.mode === "dhcp" || f.mode === "auto") && <Row label={t("DNS servers")} htmlFor={`${k}-dns`} hint={t("Empty keeps the current ones.")}><Input id={`${k}-dns`} className="text-base sm:text-sm" value={f.dns} onChange={(e) => set({ dns: e.target.value })} /></Row>}
      </section>
    );
  };

  const lastRate = samples[samples.length - 1];
  const wgPeers = vpnCfg?.wireguard?.peers ?? [];
  const wgLive = stats?.vpn.wireguard ?? {};
  const isWg = nic?.driver === "wireguard";
  const fmtHs = (sec?: number) => (!sec ? "Sem handshake" : new Date(sec * 1000).toLocaleString(locale));

  return (
    <div className="space-y-5">
      <PageHeader title={reg?.alias || name} subtitle={nic?.kind === "vpn" ? "Monitoramento da interface virtual VPN" : t("Interface settings")}>
        {nic?.kind === "vpn" && (
          <Button size="sm" variant="outline" asChild>
            <Link href="/vpn"><ExternalLink className="mr-2 h-3.5 w-3.5" />Configurar VPN</Link>
          </Button>
        )}
      </PageHeader>
      <Alerts error={error} />
      {!form && !error && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}

      {nic?.kind === "vpn" && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Card className="p-4">
              <p className="text-xs text-muted-foreground">Endereço IP</p>
              <p className="mt-1 text-xl font-semibold tabular-nums">{nic.ipv4[0] ?? "—"}</p>
              <p className="mt-0.5 text-xs text-muted-foreground">Zona: {form?.role || "VPN"}</p>
            </Card>
            <Card className="p-4">
              <p className="text-xs text-muted-foreground">Status / Porta / MTU</p>
              <p className="mt-1 flex items-center gap-2 text-lg font-semibold">
                <span className={`h-2.5 w-2.5 rounded-full ${nic.carrier ? "gk-live-dot bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" />
                {nic.carrier ? "Conectado" : "Desconectado"}
              </p>
              <p className="mt-0.5 text-xs tabular-nums text-muted-foreground">
                {isWg ? `UDP ${vpnCfg?.wireguard?.port ?? 51820}` : nic.driver === "openvpn" ? `${(vpnCfg?.openvpn?.proto ?? "udp").toUpperCase()} ${vpnCfg?.openvpn?.port ?? 1194}` : "Tailscale"} · MTU {nic.mtu ?? "—"}
              </p>
            </Card>
            <Card className="p-4">
              <p className="text-xs text-muted-foreground">Vazão agora</p>
              <p className="mt-1 text-lg font-semibold tabular-nums">{lastRate ? `↓ ${bits(lastRate.rx * 1000)}` : "Amostrando…"}</p>
              <p className="mt-0.5 text-xs tabular-nums text-muted-foreground">{lastRate ? `↑ ${bits(lastRate.tx * 1000)}` : "Atualiza a cada 3 s"}</p>
            </Card>
            <Card className="p-4">
              <p className="text-xs text-muted-foreground">Total desde o boot</p>
              <p className="mt-1 text-lg font-semibold tabular-nums">↓ {size(nic.rx)} · ↑ {size(nic.tx)}</p>
              <p className="mt-0.5 text-xs tabular-nums text-muted-foreground">{nic.rx_packets.toLocaleString(locale)} rx / {nic.tx_packets.toLocaleString(locale)} tx · {nic.errors} erros</p>
            </Card>
          </div>

          <Card className="p-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold">Vazão do túnel ao vivo</h2>
                <p className="text-xs text-muted-foreground">Amostras a cada 3 segundos (últimos ~2 minutos) em kb/s.</p>
              </div>
              <div className="flex gap-3 text-xs text-muted-foreground">
                <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-blue-500" />Entrada (RX)</span>
                <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-teal-500" />Saída (TX)</span>
              </div>
            </div>
            <div className="h-48">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={samples} margin={{ left: 0, right: 8, top: 6, bottom: 0 }}>
                  <defs>
                    <linearGradient id="wg-rx" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.32} />
                      <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="wg-tx" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#0d9488" stopOpacity={0.28} />
                      <stop offset="100%" stopColor="#0d9488" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid vertical={false} stroke="hsl(var(--border))" />
                  <XAxis dataKey="time" tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} minTickGap={30} />
                  <YAxis width={46} tick={{ fontSize: 11, fill: "hsl(var(--muted-foreground))" }} axisLine={false} tickLine={false} unit="k" />
                  <Tooltip contentStyle={{ background: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12, color: "hsl(var(--popover-foreground))" }} formatter={(v: number, n: string) => [`${v} kb/s`, n === "rx" ? "Entrada" : "Saída"]} />
                  <Area type="monotone" dataKey="rx" stroke="#3b82f6" fill="url(#wg-rx)" strokeWidth={2} isAnimationActive={false} />
                  <Area type="monotone" dataKey="tx" stroke="#0d9488" fill="url(#wg-tx)" strokeWidth={2} isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Card>

          {isWg && (
            <Card className="overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/25 px-4 py-3">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <h2 className="text-sm font-semibold">Peers WireGuard</h2>
                </div>
                {vpnCfg?.wg_pubkey && <span className="truncate font-mono text-[11px] text-muted-foreground" title={vpnCfg.wg_pubkey}>Chave pública: {vpnCfg.wg_pubkey.slice(0, 18)}…</span>}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[680px] text-[13px]">
                  <thead>
                    <tr className="border-b border-border text-left text-xs text-muted-foreground">
                      <th className="px-4 py-2 font-medium">Nome</th>
                      <th className="px-3 py-2 font-medium">IP do túnel</th>
                      <th className="px-3 py-2 font-medium">Endpoint</th>
                      <th className="px-3 py-2 font-medium">Último handshake</th>
                      <th className="px-3 py-2 font-medium">RX / TX</th>
                      <th className="px-4 py-2 text-right font-medium">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/80">
                    {wgPeers.map((p) => {
                      const live = wgLive[p.pubkey];
                      const online = !!live && live.handshake > 0 && Date.now() / 1000 - live.handshake < 180;
                      return (
                        <tr key={p.pubkey} className="transition-colors hover:bg-muted/40">
                          <td className="px-4 py-2.5 font-medium">{p.name}</td>
                          <td className="px-3 py-2.5 font-mono text-xs tabular-nums">{p.ip}</td>
                          <td className="px-3 py-2.5 font-mono text-xs tabular-nums text-muted-foreground">{live?.endpoint ?? "—"}</td>
                          <td className="px-3 py-2.5 text-xs tabular-nums text-muted-foreground">{fmtHs(live?.handshake)}</td>
                          <td className="px-3 py-2.5 text-xs tabular-nums">{live ? `↓ ${size(live.rx)} / ↑ ${size(live.tx)}` : "—"}</td>
                          <td className="px-4 py-2.5 text-right">
                            <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${online ? "border-emerald-500/25 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "border-border bg-muted text-muted-foreground"}`}>
                              <span className={`h-1.5 w-1.5 rounded-full ${online ? "bg-emerald-500" : "bg-slate-400"}`} aria-hidden="true" />
                              {online ? "Online" : "Aguardando"}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                    {wgPeers.length === 0 && (
                      <tr><td colSpan={6} className="px-4 py-8 text-center text-muted-foreground">Nenhum peer WireGuard cadastrado.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </div>
      )}

      {form && nic && sys && (
        <form onSubmit={(e) => { e.preventDefault(); save(); }}>
          <Card>
            <section className="py-3" aria-label={t("General")}>
              <Row label={t("Name")} htmlFor="if-alias"><Input id="if-alias" className="text-base sm:text-sm" placeholder={name} value={form.alias} onChange={(e) => setForm({ ...form, alias: e.target.value })} /></Row>
              <Row label="Hardware"><p className="text-sm sm:pt-2">{name} · {kindLabel(nic, sys.hypervisor, t)}{nic.driver ? ` · driver ${nic.driver}` : ""}<span className="block font-mono text-xs text-muted-foreground">{nic.mac && nic.mac !== "00:00:00:00:00:00" ? `${nic.mac} · ` : ""}MTU {nic.mtu ?? "—"}</span></p></Row>
              <Row label={t("Network zone")} htmlFor="if-role" hint={<Link className="underline underline-offset-2" href="/firewall/zones">{t("Create or change zones")}</Link>}><select id="if-role" className={fieldClass} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>{Array.from(new Set([...defs.map((d) => d.name), form.role])).map((z) => <option key={z}>{z}</option>)}</select></Row>
              <Row label={t("Contracted bandwidth")} hint={t("For reference only; it does not limit traffic.")}>
                <div className="grid grid-cols-2 gap-2">
                  <Input className="text-base sm:text-sm" aria-label={t("Download (Mb/s)")} placeholder={t("Download (Mb/s)")} inputMode="numeric" value={form.down} onChange={(e) => setForm({ ...form, down: e.target.value.replace(/\D/g, "") })} />
                  <Input className="text-base sm:text-sm" aria-label={t("Upload (Mb/s)")} placeholder={t("Upload (Mb/s)")} inputMode="numeric" value={form.up} onChange={(e) => setForm({ ...form, up: e.target.value.replace(/\D/g, "") })} />
                </div>
              </Row>
            </section>
            {nic.kind === "vpn" ? (
              <p className="mx-5 mb-4 rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 py-2 text-sm text-blue-800 dark:text-blue-200">
                O IP, a porta e os peers desta interface virtual são gerenciados automaticamente pela tela <Link href="/vpn" className="font-medium underline">VPN</Link> (não entram no Netplan).
              </p>
            ) : (
              <>
                {nic.management && <p className="mx-5 mb-4 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-800 dark:text-amber-300">{t("This is the management interface. After applying you have 5 minutes to confirm in the panel, at the new address if it changes.")}</p>}
                {section("v4")}
                {section("v6")}
              </>
            )}
          </Card>
          <div className="sticky bottom-0 mt-4 flex gap-2 border-t border-border bg-background py-3">
            <Button type="submit" disabled={saving}>{saving ? t("Saving…") : t("Save")}</Button>
            <Button variant="ghost" asChild><Link href="/network/interfaces">{t("Cancel")}</Link></Button>
          </div>
        </form>
      )}
    </div>
  );
}
