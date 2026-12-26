"use client";

import { useState } from "react";
import { Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";

// Peças compartilhadas pelas telas de cadastro (regras, NAT, rotas, objetos...).
export const fieldClass = "h-9 w-full rounded-md border border-input bg-background px-3 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary";

export function Alerts({ error, notice, test }: { error?: string; notice?: string; test?: string }) {
  return (
    <>
      {test && <div role="note" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">{test}</div>}
      {error && <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">{error}</div>}
      {notice && <div role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-700 dark:text-emerald-300">{notice}</div>}
    </>
  );
}

export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: string; children?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted-foreground">{subtitle}</p>}
      </div>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  );
}

export function SwitchButton({ on, label, disabled, onClick }: { on: boolean; label: string; disabled?: boolean; onClick: () => void }) {
  return (
    <button role="switch" aria-checked={on} aria-label={label} disabled={disabled} onClick={onClick}
      className={`relative h-5 w-9 shrink-0 rounded-full transition-colors duration-200 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary disabled:opacity-50 ${on ? "bg-primary" : "bg-muted-foreground/40"}`}>
      <span className={`absolute left-0.5 top-0.5 h-4 w-4 rounded-full bg-white shadow-sm transition-transform duration-200 ease-out motion-reduce:transition-none ${on ? "translate-x-4" : "translate-x-0"}`} />
    </button>
  );
}

// Botão de lixeira que pede confirmação na própria linha (sem window.confirm).
export function DeleteButton({ label, busy, onConfirm }: { label: string; busy?: boolean; onConfirm: () => void }) {
  const { t } = useI18n();
  const [asking, setAsking] = useState(false);
  if (asking) {
    return (
      <span className="inline-flex items-center gap-1">
        <Button size="sm" variant="destructive" disabled={busy} onClick={() => { onConfirm(); setAsking(false); }}>{t("Confirm")}</Button>
        <Button size="sm" variant="outline" onClick={() => setAsking(false)}>{t("Cancel")}</Button>
      </span>
    );
  }
  return (
    <button onClick={() => setAsking(true)} className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-rose-600" aria-label={`${t("Delete")}: ${label}`}>
      <Trash2 className="h-4 w-4" />
    </button>
  );
}
