"use client";

import { useCallback, useEffect, useState } from "react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alerts, PageHeader, SwitchButton } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { errText, lines } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Cfg = { enabled: boolean; block_doh: boolean; block_dot: boolean; block_quic: boolean; extra_ips: string[]; except_ips: string[] };
type State = { enabled: boolean; doh_v4: number; doh_v6: number; dropped: [number, number]; ifaces: string[]; at: string } | null;

export default function AntiDohPage() {
  const { locale } = useI18n();
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [state, setState] = useState<State>(null);
  const [extra, setExtra] = useState("");
  const [exc, setExc] = useState("");
  const [error, setError] = useState("");
  const apply = useApply("antidoh-apply");

  const load = useCallback(async () => {
    try {
      const r = await fetch("/intel/antidoh", { cache: "no-store" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = (await r.json()) as { settings: Cfg; state: State };
      setCfg(d.settings); setState(d.state);
      setExtra(d.settings.extra_ips.join("\n"));
      setExc(d.settings.except_ips.join("\n"));
      setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const save = async () => {
    if (!cfg) return;
    let saved: Cfg | null = null;
    await apply.apply(async () => {
      saved = await putJson("/intel/antidoh", { ...cfg, extra_ips: lines(extra), except_ips: lines(exc) });
    });
    if (saved) setCfg(saved);
    await load();
  };

  return (
    <div className="space-y-5">
      <PageHeader title="Anti-DoH / QUIC" subtitle="Impede que navegadores e apps contornem o filtro web/DNS usando DNS-over-HTTPS (DoH), DNS-over-TLS (DoT) ou QUIC (UDP/443)." />
      <Alerts error={error} />
      {apply.note}

      <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border lg:grid-cols-3">
        <div className="bg-card p-4"><dt className="text-[13px] text-muted-foreground">Estado</dt><dd className="mt-1 text-2xl font-semibold">{state?.enabled ? "Ativo" : "Desligado"}</dd></div>
        <div className="bg-card p-4"><dt className="text-[13px] text-muted-foreground">Servidores DoH bloqueados</dt><dd className="mt-1 text-2xl font-semibold tabular-nums">{state ? `${state.doh_v4} v4 · ${state.doh_v6} v6` : "—"}</dd></div>
        <div className="bg-card p-4"><dt className="text-[13px] text-muted-foreground">Pacotes recusados</dt><dd className="mt-1 text-2xl font-semibold tabular-nums">{(state?.dropped?.[0] ?? 0).toLocaleString(locale)}</dd></div>
      </dl>

      {cfg && (
        <Card>
          <FormSection title="Política anti-evasão">
            <FormRow label="Proteção ativa"><SwitchButton on={cfg.enabled} label="Ativar Anti-DoH / QUIC" onClick={() => setCfg({ ...cfg, enabled: !cfg.enabled })} /></FormRow>
            <FormRow label="Bloquear DoH público" hint="Rejeita TCP/UDP 443 para servidores DoH conhecidos (Cloudflare, Google, Quad9, AdGuard, NextDNS, OpenDNS, CleanBrowsing, Mullvad, ControlD) em IPv4 e IPv6.">
              <label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={cfg.block_doh} onChange={(e) => setCfg({ ...cfg, block_doh: e.target.checked })} />Ativar lista curada DoH</label>
            </FormRow>
            <FormRow label="Bloquear DoT (porta 853)" hint="Rejeita DNS-over-TLS na saída para a WAN.">
              <label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={cfg.block_dot} onChange={(e) => setCfg({ ...cfg, block_dot: e.target.checked })} />Bloquear TCP/UDP 853</label>
            </FormRow>
            <FormRow label="Bloquear QUIC (UDP 443)" hint="Força navegadores a usar HTTPS/TCP padrão, permitindo inspeção de SNI/TLS pelo Suricata e filtro web.">
              <label className="flex items-center gap-2 text-sm sm:pt-2"><input type="checkbox" checked={cfg.block_quic} onChange={(e) => setCfg({ ...cfg, block_quic: e.target.checked })} />Bloquear UDP/443</label>
            </FormRow>
            <FormRow label="IPs DoH extras" hint="Um IP ou CIDR (IPv4 ou IPv6) por linha.">
              <textarea className="min-h-[80px] w-full rounded-md border border-border bg-background px-3 py-2 text-sm" value={extra} onChange={(e) => setExtra(e.target.value)} />
            </FormRow>
            <FormRow label="Exceções (origens liberadas)" hint="Hosts internos ou redes que podem usar DoH/DoT/QUIC livremente.">
              <textarea className="min-h-[80px] w-full rounded-md border border-border bg-background px-3 py-2 text-sm" value={exc} onChange={(e) => setExc(e.target.value)} />
            </FormRow>
          </FormSection>
          <div className="border-t border-border px-5 py-3">
            <Button onClick={save} disabled={apply.busy}>Salvar e aplicar</Button>
          </div>
        </Card>
      )}
    </div>
  );
}
