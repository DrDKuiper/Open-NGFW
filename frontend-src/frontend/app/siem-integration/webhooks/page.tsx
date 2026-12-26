"use client";

import { useCallback, useEffect, useState } from "react";
import { Plus, Send, Trash2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alerts, PageHeader, SwitchButton, fieldClass } from "@/components/crud";
import { FormRow, FormSection } from "@/components/FormRow";
import { putJson, useApply } from "@/components/ApplyNote";
import { errText } from "@/lib/engines";
import { useI18n } from "@/lib/i18n";

type Kind = "slack" | "teams" | "discord" | "telegram" | "generic";
type Target = { id: string; name: string; kind: Kind; url: string; chat_id?: string; secret?: string; has_secret?: boolean; enabled: boolean };
type Triggers = { ips_critical: boolean; ips_high: boolean; quarantine: boolean; ndr_high: boolean; wan_link: boolean; new_path: boolean };
type Cfg = { enabled: boolean; cooldown_min: number; triggers: Triggers; targets: Target[] };
type Delivery = { at: string; target: string; event: string; title: string; ok: boolean; status: number; error: string };

const KIND_LABEL: Record<Kind, string> = { slack: "Slack", teams: "Microsoft Teams", discord: "Discord", telegram: "Telegram", generic: "Webhook JSON (HMAC)" };
const EMPTY_T: Target = { id: "", name: "", kind: "slack", url: "", chat_id: "", secret: "", enabled: true };

export default function WebhooksPage() {
  const { locale } = useI18n();
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [history, setHistory] = useState<Delivery[]>([]);
  const [draft, setDraft] = useState<Target>(EMPTY_T);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [testing, setTesting] = useState("");
  const apply = useApply("webhook-apply");

  const load = useCallback(async () => {
    try {
      const r = await fetch("/intel/webhooks", { cache: "no-store" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = (await r.json()) as { settings: Cfg; state?: { history?: Delivery[] } };
      setCfg(d.settings);
      setHistory(d.state?.history ?? []);
      setError("");
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const save = async (next: Cfg) => {
    let saved: Cfg | null = null;
    await apply.apply(async () => { saved = await putJson("/intel/webhooks", next); });
    if (saved) setCfg(saved);
    await load();
  };

  const addTarget = (e: React.FormEvent) => {
    e.preventDefault();
    if (!cfg) return;
    if (!draft.name.trim() || !/^https?:\/\//i.test(draft.url.trim())) { setError("Informe nome e URL válida (https:// ou http:// privado na LAN)."); return; }
    setError("");
    const id = `wh_${Math.random().toString(36).slice(2, 10)}`;
    setCfg({ ...cfg, targets: [...cfg.targets, { ...draft, id, name: draft.name.trim(), url: draft.url.trim() }] });
    setDraft(EMPTY_T);
    setNotice("Destino adicionado à lista. Clique em \"Salvar e aplicar\" abaixo para ativar.");
  };

  const testTarget = async (id: string) => {
    setTesting(id); setError(""); setNotice("");
    try {
      const r = await fetch("/intel/webhooks/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) });
      const j = (await r.json()) as { ok: boolean; status: number; error: string };
      if (j.ok) setNotice(`Teste enviado com sucesso (HTTP ${j.status}).`);
      else setError(`Falha no teste: ${j.error || `HTTP ${j.status}`}`);
    } catch (e) { setError(errText(e)); } finally { setTesting(""); }
  };

  return (
    <div className="space-y-5">
      <PageHeader title="Notificações (Webhooks)" subtitle="Envio automático de alertas críticos (IPS, quarentena, NDR e queda de link WAN) para Slack, Teams, Discord, Telegram ou webhook JSON." />
      <Alerts error={error} notice={notice} />
      {apply.note}

      {cfg && (
        <>
          <Card>
            <FormSection title="Configuração geral">
              <FormRow label="Status"><SwitchButton on={cfg.enabled} label="Ativar notificações" onClick={() => setCfg({ ...cfg, enabled: !cfg.enabled })} /></FormRow>
              <FormRow label="Cooldown (minutos)" hint="Tempo mínimo entre alertas repetidos do mesmo evento/host.">
                <Input className="w-28" inputMode="numeric" value={cfg.cooldown_min} onChange={(e) => setCfg({ ...cfg, cooldown_min: Number(e.target.value.replace(/\D/g, "")) || 15 })} />
              </FormRow>
              <FormRow label="Eventos monitorados">
                <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm sm:pt-1.5">
                  {([
                    ["ips_critical", "IPS crítico"],
                    ["ips_high", "IPS alto"],
                    ["quarantine", "Quarentena de hosts"],
                    ["ndr_high", "Anomalia NDR (score ≥ 60)"],
                    ["wan_link", "Queda/retorno de link WAN"],
                    ["new_path", "Caminho novo na rede (após 14 dias de aprendizado)"],
                  ] as const).map(([k, l]) => (
                    <label key={k} className="flex items-center gap-2">
                      <input type="checkbox" checked={cfg.triggers[k]} onChange={(e) => setCfg({ ...cfg, triggers: { ...cfg.triggers, [k]: e.target.checked } })} />{l}
                    </label>
                  ))}
                </div>
              </FormRow>
            </FormSection>
            <div className="border-t border-border px-5 py-3">
              <Button onClick={() => save(cfg)} disabled={apply.busy}>Salvar e aplicar</Button>
            </div>
          </Card>

          <Card>
            <CardHeader className="pb-3"><CardTitle className="text-base">Destinos ({cfg.targets.length})</CardTitle></CardHeader>
            <CardContent className="space-y-4">
              {cfg.targets.length > 0 && (
                <div className="overflow-x-auto rounded-md border border-border">
                  <table className="w-full min-w-[680px] text-sm">
                    <thead><tr className="border-b border-border text-left text-xs text-muted-foreground">
                      <th className="px-3 py-2 font-medium">Nome</th><th className="px-3 py-2 font-medium">Canal</th>
                      <th className="px-3 py-2 font-medium">URL</th><th className="px-3 py-2 font-medium">Ativo</th>
                      <th className="px-3 py-2 text-right font-medium">Ações</th>
                    </tr></thead>
                    <tbody className="divide-y divide-border">
                      {cfg.targets.map((t) => (
                        <tr key={t.id}>
                          <td className="px-3 py-2.5 font-medium">{t.name}{t.has_secret && <span className="ml-2 rounded bg-muted px-1.5 py-0.5 text-[10px]">HMAC</span>}</td>
                          <td className="px-3 py-2.5 text-muted-foreground">{KIND_LABEL[t.kind]}</td>
                          <td className="max-w-[260px] truncate px-3 py-2.5 text-xs text-muted-foreground" title={t.url}>{t.url}</td>
                          <td className="px-3 py-2.5"><SwitchButton on={t.enabled} label={t.name} onClick={() => setCfg({ ...cfg, targets: cfg.targets.map((x) => x.id === t.id ? { ...x, enabled: !x.enabled } : x) })} /></td>
                          <td className="px-3 py-2.5 text-right">
                            <span className="inline-flex gap-2">
                              <Button size="sm" variant="outline" disabled={testing === t.id} onClick={() => testTarget(t.id)}><Send className="mr-1.5 h-3.5 w-3.5" />Testar</Button>
                              <Button size="sm" variant="ghost" aria-label={`Remover ${t.name}`} onClick={() => setCfg({ ...cfg, targets: cfg.targets.filter((x) => x.id !== t.id) })}><Trash2 className="h-4 w-4" /></Button>
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <form onSubmit={addTarget} className="grid gap-3 rounded-md border border-dashed border-border p-3 sm:grid-cols-2 lg:grid-cols-[1fr_180px_2fr_auto]">
                <Input placeholder="Nome (ex.: SOC Teams)" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
                <select className={fieldClass} value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value as Kind })}>
                  {Object.entries(KIND_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
                <Input placeholder="https://..." value={draft.url} onChange={(e) => setDraft({ ...draft, url: e.target.value })} />
                <Button type="submit" variant="outline"><Plus className="mr-1.5 h-4 w-4" />Adicionar</Button>
                {draft.kind === "telegram" && <Input placeholder="Chat ID (ex.: -100123456)" value={draft.chat_id ?? ""} onChange={(e) => setDraft({ ...draft, chat_id: e.target.value })} />}
                {draft.kind === "generic" && <Input type="password" placeholder="Segredo HMAC-SHA256 (opcional)" value={draft.secret ?? ""} onChange={(e) => setDraft({ ...draft, secret: e.target.value })} />}
              </form>
            </CardContent>
          </Card>

          <Card className="relative overflow-x-auto">
            <CardHeader className="pb-2"><CardTitle className="text-base">Últimas entregas</CardTitle></CardHeader>
            <table className="w-full min-w-[640px] text-sm">
              <thead><tr className="border-y border-border text-left text-xs text-muted-foreground">
                <th className="px-4 py-2 font-medium">Data</th><th className="px-3 py-2 font-medium">Destino</th>
                <th className="px-3 py-2 font-medium">Evento</th><th className="px-4 py-2 font-medium">Resultado</th>
              </tr></thead>
              <tbody className="divide-y divide-border">
                {history.map((h, i) => (
                  <tr key={`${h.at}-${i}`}>
                    <td className="px-4 py-2 tabular-nums text-muted-foreground">{new Date(h.at).toLocaleString(locale)}</td>
                    <td className="px-3 py-2 font-medium">{h.target}</td>
                    <td className="px-3 py-2">{h.title}</td>
                    <td className={`px-4 py-2 text-xs font-medium ${h.ok ? "text-emerald-700 dark:text-emerald-300" : "text-rose-700 dark:text-rose-300"}`}>{h.ok ? `OK (${h.status})` : h.error || `HTTP ${h.status}`}</td>
                  </tr>
                ))}
                {!history.length && <tr><td colSpan={4} className="px-4 py-8 text-center text-muted-foreground">Nenhuma notificação enviada ainda.</td></tr>}
              </tbody>
            </table>
          </Card>
        </>
      )}
    </div>
  );
}
