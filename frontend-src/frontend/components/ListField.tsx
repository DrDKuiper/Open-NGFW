"use client";

import { BASE } from "@/lib/base";
import { useState } from "react";
import { List as ListIcon, Minus, Plus, X } from "lucide-react";
import { FormRow } from "@/components/FormRow";
import { fieldClass } from "@/components/crud";
import { Book, Kind, resolve } from "@/lib/lists";
import { useI18n } from "@/lib/i18n";

// Campo de listas, como no Winbox: fechado não entra nada; "+" abre, "−" tira. As listas somam ao que foi digitado.
export default function ListField({ id, label, kind, value, onChange, book }: { id: string; label: string; kind: Kind; value: string[]; onChange: (v: string[]) => void; book: Book }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const chosen = value.filter((v) => v.startsWith("@")), lists = book.lists.filter((l) => l.kind === kind);
  const btn = "flex h-9 w-9 flex-none items-center justify-center rounded-md border border-input text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary";
  const create = <a href={`${BASE}/firewall/lists?new=${kind}`} target="_blank" rel="noreferrer" className="text-[13px] text-muted-foreground underline underline-offset-2 hover:text-foreground">{t("Create a list")}</a>;
  return (
    <FormRow label={label}>
      {!open && !chosen.length ? <div className="flex items-center gap-3"><button type="button" className={btn} onClick={() => setOpen(true)} title={t("Add list")} aria-label={`${t("Add list")}: ${label}`}><Plus className="h-4 w-4" /></button><span className="text-[13px] text-muted-foreground">{t("No list: only what was typed counts.")}</span></div> : (
        <div className="flex items-start gap-2">
          <div role="group" aria-label={label} className="min-w-0 flex-1 space-y-2">
            {chosen.map((v) => { const items = resolve(v, kind, book); return (
              <span key={v} title={items?.slice(0, 12).join(", ")} className={`mr-1.5 inline-flex max-w-full items-center gap-1 rounded border py-0.5 pl-2 text-sm ${items ? "border-border bg-muted" : "border-rose-500/50 bg-rose-500/10 text-rose-700 dark:text-rose-300"}`}>
                <ListIcon className="h-3.5 w-3.5 flex-none text-primary" aria-hidden="true" /><span className="min-w-0 truncate">{v.slice(1)}</span><span className="text-xs text-muted-foreground">{items ? `(${items.length})` : t("(empty or removed)")}</span>
                <button type="button" onClick={() => onChange(value.filter((x) => x !== v))} aria-label={`${t("Remove")}: ${v.slice(1)}`} className="flex h-6 w-6 flex-none items-center justify-center rounded text-muted-foreground hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"><X className="h-3.5 w-3.5" /></button></span>); })}
            {lists.length > 0 ? <select id={id} aria-label={label} className={`${fieldClass} !h-10`} value="" onChange={(e) => e.target.value && onChange([...value, `@${e.target.value}`])}><option value="">{t("Choose a list")}…</option>{lists.map((l) => <option key={l.name} value={l.name} disabled={!l.items.length || chosen.includes(`@${l.name}`)}>{l.name} ({l.items.length})</option>)}</select>
              : <p className="pt-2 text-[13px] text-muted-foreground">{t("There are no lists of this type yet.")}</p>}
            {create}
          </div>
          <button type="button" className={btn} onClick={() => { setOpen(false); onChange(value.filter((v) => !v.startsWith("@"))); }} title={t("Remove condition")} aria-label={`${t("Remove condition")}: ${label}`}><Minus className="h-4 w-4" /></button>
        </div>)}
    </FormRow>
  );
}
