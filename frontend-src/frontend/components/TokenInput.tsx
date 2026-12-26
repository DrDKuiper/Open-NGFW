"use client";

import { useRef, useState } from "react";
import { X } from "lucide-react";
import { Book, Kind, clean, resolve, split } from "@/lib/lists";
import { useI18n } from "@/lib/i18n";

export const named = (kind: Kind, b: Book) => (kind === "ip" ? b.addr.filter((o) => ["host", "subnet", "range", "wildcard"].includes(o.address_type)).map((o) => [o.name, o.value]) : kind === "port" ? [...b.addr.filter((o) => o.address_type === "port").map((o) => [o.name, o.value]), ...b.svc.filter((o) => o.dst_port).map((o) => [o.name, o.dst_port as string])] : []) as [string, string][];
// serve para o campo: valor válido, objeto cadastrado ou lista do mesmo tipo com itens
export const goodToken = (tok: string, kind: Kind, b: Book) => (tok.startsWith("@") ? !!resolve(tok, kind, b) : clean(kind, tok) !== null || named(kind, b).some(([n]) => n === tok));

// Campo de vários itens digitados (valores e objetos). As listas ("@Nome") ficam no ListField e passam por aqui sem aparecer.
export default function TokenInput({ id, kind, value, onChange, book, placeholder, label }: { id: string; kind: Kind; value: string[]; onChange: (v: string[]) => void; book: Book; placeholder: string; label?: string }) {
  const { t } = useI18n();
  const [typing, setTyping] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const opts = named(kind, book), typed = value.filter((v) => !v.startsWith("@")), lists = value.filter((v) => v.startsWith("@"));
  const put = (v: string[]) => onChange([...v, ...lists]);
  const add = (text: string) => { setTyping(""); const more = split(kind, text).map((x) => clean(kind, x) ?? x).filter((x) => !/^any$/i.test(x)); if (more.length) put(Array.from(new Set([...typed, ...more]))); };
  return (
    <div>
      <div onClick={(e) => e.target === e.currentTarget && input.current?.focus()} className="flex min-h-10 w-full flex-wrap items-center gap-1.5 rounded-md border border-input bg-background px-2 py-1.5 focus-within:outline focus-within:outline-2 focus-within:outline-primary">
        {typed.map((v) => { const ok = goodToken(v, kind, book); return (
          <span key={v} title={ok ? resolve(v, kind, book)?.slice(0, 12).join(", ") : t("Not a valid value")} className={`inline-flex max-w-full items-center gap-1 rounded border py-0.5 pl-2 text-sm ${ok ? "border-border bg-muted" : "border-rose-500/50 bg-rose-500/10 text-rose-700 dark:text-rose-300"}`}>
            <span className="min-w-0 truncate">{v}</span>
            <button type="button" onClick={() => { put(typed.filter((x) => x !== v)); input.current?.focus(); }} aria-label={`${t("Remove")}: ${v}`} className="flex h-6 w-6 flex-none items-center justify-center rounded text-muted-foreground hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"><X className="h-3.5 w-3.5" /></button></span>); })}
        <input ref={input} id={id} aria-label={label} list={`${id}-opts`} autoComplete="off" className="h-7 min-w-32 flex-1 bg-transparent px-1 text-base outline-none placeholder:text-muted-foreground sm:text-sm" placeholder={typed.length ? t("Add another…") : placeholder} value={typing}
          onChange={(e) => { const v = e.target.value, how = (e.nativeEvent as InputEvent).inputType; if (/[,;\n]/.test(v) || (how !== "insertText" && !how?.startsWith("delete") && opts.some(([n]) => n === v))) add(v); else setTyping(v); }}
          onPaste={(e) => { const v = e.clipboardData.getData("text"); if (split(kind, v).length > 1) { e.preventDefault(); add(typing + v); } }}
          onKeyDown={(e) => { if (e.key === "Enter" && typing.trim()) { e.preventDefault(); add(typing); } else if (e.key === "Backspace" && !typing && typed.length) { e.preventDefault(); put(typed.slice(0, -1)); setTyping(typed[typed.length - 1]); } }}
          onBlur={() => typing.trim() && add(typing)} />
        <datalist id={`${id}-opts`}>{opts.map(([n, v]) => <option key={n} value={n}>{v}</option>)}</datalist>
      </div>
    </div>
  );
}
