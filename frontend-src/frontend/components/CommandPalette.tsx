"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Search } from "lucide-react";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { NAV } from "@/lib/nav";
import { useI18n } from "@/lib/i18n";

const fold = (s: string) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();

export default function CommandPalette() {
  const { t, locale } = useI18n();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const items = useMemo(
    () =>
      NAV.flatMap((g) =>
        g.items.flatMap((i) =>
          i.tabs.map((tab) => ({
            href: tab.href,
            title: t(tab.title),
            parent: i.tabs.length > 1 ? `${t(g.title)} · ${t(i.title)}` : t(g.title),
            Icon: i.icon,
          })),
        ),
      ),
    [t],
  );

  const matches = useMemo(() => {
    const s = fold(q.trim());
    if (!s) return items.slice(0, 14);
    return items.filter((x) => fold(`${x.title} ${x.parent} ${x.href}`).includes(s)).slice(0, 18);
  }, [items, q]);

  useEffect(() => setIdx(0), [q, open]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      }
    };
    const onOpen = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener("gk:open-cmd", onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("gk:open-cmd", onOpen);
    };
  }, []);

  useEffect(() => {
    if (open) {
      setQ("");
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const go = (href: string) => {
    setOpen(false);
    router.push(href);
  };

  const onInputKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setIdx((v) => (matches.length ? (v + 1) % matches.length : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setIdx((v) => (matches.length ? (v - 1 + matches.length) % matches.length : 0));
    } else if (e.key === "Enter" && matches[idx]) {
      e.preventDefault();
      go(matches[idx].href);
    }
  };

  const isPt = locale === "pt-BR";

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="max-w-lg gap-0 overflow-hidden p-0">
        <DialogHeader className="sr-only">
          <DialogTitle>{isPt ? "Ir para tela ou seção" : "Jump to page"}</DialogTitle>
        </DialogHeader>
        <div className="flex items-center gap-2.5 border-b border-border px-4 py-3">
          <Search className="h-4 w-4 flex-none text-muted-foreground" aria-hidden="true" />
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={onInputKey}
            placeholder={isPt ? "Ir para uma tela, regra, relatório…" : "Jump to a page, rule, report…"}
            aria-label={isPt ? "Pesquisar no painel" : "Search panel"}
            className="w-full bg-transparent text-sm text-foreground placeholder:text-muted-foreground focus:outline-none"
          />
          <kbd className="hidden rounded border border-border bg-muted px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground sm:inline">Esc</kbd>
        </div>
        <ul className="max-h-80 overflow-y-auto p-1.5" role="listbox">
          {matches.map((item, i) => (
            <li key={item.href} role="option" aria-selected={i === idx}>
              <button
                type="button"
                onMouseEnter={() => setIdx(i)}
                onClick={() => go(item.href)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm transition-colors duration-150 ${
                  i === idx ? "bg-primary/12 text-foreground" : "text-muted-foreground hover:bg-muted/60 hover:text-foreground"
                }`}
              >
                <item.Icon className="h-4 w-4 flex-none text-primary" aria-hidden="true" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium text-foreground">{item.title}</span>
                  <span className="block truncate text-xs text-muted-foreground">{item.parent}</span>
                </span>
                {i === idx && <ArrowRight className="h-3.5 w-3.5 flex-none text-primary" aria-hidden="true" />}
              </button>
            </li>
          ))}
          {matches.length === 0 && (
            <li className="px-3 py-8 text-center text-sm text-muted-foreground">
              {isPt ? "Nenhuma tela encontrada." : "No pages found."}
            </li>
          )}
        </ul>
      </DialogContent>
    </Dialog>
  );
}
