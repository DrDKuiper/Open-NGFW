"use client";

import { useCallback, useEffect, useState } from "react";
import { ShieldOff } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, fieldClass } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { errText, lines } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type QHost = { target: string; kind: "ip" | "mac"; reason: string; added_at: number; expires_at: number | null; by: string };
type QCfg = { enabled: boolean; auto: boolean; auto_score: number; auto_hours: number; protected: string[]; remediation: string[]; hosts: QHost[] };
type QState = { enabled: boolean; active_count: number; hosts: QHost[]; dropped: [number, number]; skipped?: string[]; at: string } | null;

const MAC_RE = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i;
const IP_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const okIp = (s: string) => { const m = IP_RE.exec(s); return !!m && m.slice(1).every((x) => Number(x) < 256); };

export default function QuarantinePage() {
  const { locale } = useI18n();
  const [cfg, setCfg] = useState<QCfg | null>(null);
  const [state, setState] = useState<QState>(null);
  const [prot, setProt] = useState("");
  const [rem, setRem] = useState("");
  const [newTarget, setNewTarget] = useState("");
  const [newReason, setNewReason] = useState("");
  const [newHours, setNewHours] = useState("4");
  const [error, setError] = useState("");
  const apply = useApply("quarantine-apply");

  const load = useCallback(async () => {
    try {
      const r = await fetch("/intel/quarantine", { cache: "no-store" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = (await r.json()) as { settings: QCfg; state: QState };
      setCfg(d.settings); setState(d.state);
      setProt(d.settings.protected.join("\n"));
      setRem(d.settings.remediation.join("\n"));
      setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const commit = async (next: QCfg) => {
    let saved: QCfg | null = null;
    await apply.apply(async () => { saved = await putJson("/intel/quarantine", next); });
    if (saved) setCfg(saved);
    await load();
  };

  const addHost = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cfg) return;
    const t = newTarget.trim().toLowerCase();
    const kind: "ip" | "mac" = MAC_RE.test(t) ? "mac" : "ip";
    if (kind === "ip" && !okIp(t)) { setError("Informe um IPv4 único válido ou MAC (aa:bb:cc:dd:ee:ff)."); return; }
    setError("");
    const now = Math.floor(Date.now() / 1000);
    const hrs = Number(newHours);
    const next: QCfg = {
      ...cfg,
      enabled: true,
      hosts: [
        ...cfg.hosts.filter((h) => h.target !== t),
        { target: t, kind, reason: newReason.trim() || "Isolado manualmente", added_at: now, expires_at: hrs > 0 ? now + hrs * 3600 : null, by: "admin" },
      ],
    };
    setNewTarget(""); setNewReason("");
    await commit(next);
  };

  const release = async (target: string) => {
    if (!cfg) return;
    await commit({ ...cfg, hosts: cfg.hosts.filter((h) => h.target !== target) });
  };

  const savePolicy = async () => {
    if (!cfg) return;
    await commit({ ...cfg, protected: lines(prot), remediation: lines(rem) });
  };

  const left = (exp: number | null) => {
    if (!exp) return "Manual";
    const s = Math.max(0, exp - Math.floor(Date.now() / 1000));
    if (s === 0) return "Expirado";
    return s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min` : `${Math.max(1, Math.round(s / 60))} min`;
  };

  return (
    <div className="space-y-5">
      <PageHeader title="Quarentena de hosts" subtitle="Isolamento imediato por IP ou MAC (tabela inet gk_quarantine), com expiração automática e exceções de suporte/EDR." />
      <Alerts error={error} />
      {apply.note}

      <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border lg:grid-cols-3">
        <div className="bg-card p-4"><dt className="text-[13px] text-muted-foreground">Hosts isolados</dt><dd className="mt-1 text-2xl font-semibold tabular-nums">{state?.active_count ?? cfg?.hosts.length ?? 0}</dd></div>
        <div className="bg-card p-4"><dt className="text-[13px] text-muted-foreground">Pacotes barrados</dt><dd className="mt-1 text-2xl font-semibold tabular-nums">{(state?.dropped?.[0] ?? 0).toLocaleString(locale)}</dd></div>
        <div className="bg-card p-4"><dt className="text-[13px] text-muted-foreground">Auto-quarentena NDR</dt><dd className="mt-1 text-2xl font-semibold">{cfg?.auto ? `Ativa (>= ${cfg.auto_score})` : "Desligada"}</dd></div>
      </dl>

      {!!state?.skipped?.length && (
        <div role="note" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">
          Alvos ignorados pelas travas de segurança: {state.skipped.join(" · ")}
        </div>
      )}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-base">Isolar host agora</CardTitle></CardHeader>
        <CardContent>
          <form onSubmit={addHost} className="grid gap-3 sm:grid-cols-[180px_1fr_140px_auto]">
            <Input placeholder="IPv4 ou MAC" value={newTarget} onChange={(e) => setNewTarget(e.target.value)} aria-label="IP ou MAC" />
            <Input placeholder="Motivo (ex.: suspeita de ransomware)" value={newReason} onChange={(e) => setNewReason(e.target.value)} aria-label="Motivo" />
            <select className={fieldClass} value={newHours} onChange={(e) => setNewHours(e.target.value)} aria-label="Duração">
              <option value="1">1 hora</option>
              <option value="4">4 horas</option>
              <option value="24">24 horas</option>
              <option value="0">Manual</option>
            </select>
            <Button type="submit" variant="destructive" disabled={apply.busy || !newTarget.trim()}>Isolar</Button>
          </form>
        </CardContent>
      </Card>

      <Card className="relative overflow-x-auto">
        <table className="w-full min-w-[700px] text-sm">
          <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
            <th className="px-4 py-2.5 font-medium">Alvo</th><th className="px-3 py-2.5 font-medium">Motivo</th>
            <th className="px-3 py-2.5 font-medium">Origem</th><th className="px-3 py-2.5 font-medium">Tempo restante</th>
            <th className="px-4 py-2.5 text-right font-medium">Ação</th>
          </tr></thead>
          <tbody className="divide-y divide-border">
            {(cfg?.hosts ?? []).map((h) => (
              <tr key={`${h.kind}:${h.target}`}>
                <td className="px-4 py-3 font-medium tabular-nums">{h.target}<span className="ml-2 rounded bg-muted px-1.5 py-0.5 text-[11px] uppercase">{h.kind}</span></td>
                <td className="px-3 py-3">{h.reason}</td>
                <td className="px-3 py-3 text-xs text-muted-foreground">{h.by}</td>
                <td className="px-3 py-3 tabular-nums">{left(h.expires_at)}</td>
                <td className="px-4 py-3 text-right"><Button size="sm" variant="outline" disabled={apply.busy} onClick={() => release(h.target)}><ShieldOff className="mr-1.5 h-3.5 w-3.5" />Liberar</Button></td>
              </tr>
            ))}
            {!(cfg?.hosts.length) && <tr><td colSpan={5} className="px-4 py-10 text-center text-muted-foreground">Nenhum host em quarentena no momento.</td></tr>}
          </tbody>
        </table>
      </Card>

      {cfg && (
        <Card>
          <FormSection title="Política de segurança e exceções">
            <FormRow label="Exceções de remediação" hint="Um por linha: IPv4, CIDR ou IP:porta (ex.: servidor de EDR, AD ou suporte) que hosts isolados continuam podendo acessar.">
              <textarea className="min-h-[88px] w-full rounded-md border border-border bg-background px-3 py-2 text-sm" value={rem} onChange={(e) => setRem(e.target.value)} placeholder={"10.0.3.10:443\n10.0.3.50"} />
            </FormRow>
            <FormRow label="Hosts protegidos" hint="IPs, CIDRs ou MACs que nunca podem entrar em quarentena (além do próprio gateway, que é protegido automaticamente).">
              <textarea className="min-h-[88px] w-full rounded-md border border-border bg-background px-3 py-2 text-sm" value={prot} onChange={(e) => setProt(e.target.value)} placeholder={"10.0.3.1\n10.0.3.5"} />
            </FormRow>
            <FormRow label="Quarentena automática (NDR)" hint="Desligada por padrão. Quando ativa, isola automaticamente hosts com score NDR acima do limiar, respeitando os hosts protegidos.">
              <div className="flex flex-wrap items-center gap-3 text-sm sm:pt-1.5">
                <label className="flex items-center gap-2"><input type="checkbox" checked={cfg.auto} onChange={(e) => setCfg({ ...cfg, auto: e.target.checked })} />Ativar auto-quarentena</label>
                <label className="flex items-center gap-1.5">Score ≥ <Input className="h-8 w-20" inputMode="numeric" value={cfg.auto_score} onChange={(e) => setCfg({ ...cfg, auto_score: Number(e.target.value.replace(/\D/g, "")) || 80 })} /></label>
                <label className="flex items-center gap-1.5">Duração (h) <Input className="h-8 w-20" inputMode="numeric" value={cfg.auto_hours} onChange={(e) => setCfg({ ...cfg, auto_hours: Number(e.target.value.replace(/\D/g, "")) || 4 })} /></label>
              </div>
            </FormRow>
          </FormSection>
          <div className="border-t border-border px-5 py-3">
            <Button onClick={savePolicy} disabled={apply.busy}>Salvar e aplicar política</Button>
          </div>
        </Card>
      )}
    </div>
  );
}
