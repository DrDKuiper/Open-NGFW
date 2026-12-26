"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { Search, Shield, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { NAV, locate } from "@/lib/nav";

const fold = (s: string) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
const focus = "focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-white";

export default function Sidebar({ open = false, onClose = () => {} }: { open?: boolean; onClose?: () => void }) {
  const { t } = useI18n();
  const pathname = usePathname();
  const here = locate(pathname);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<{ system_health?: string; uptime?: string } | null>(null);
  useEffect(() => {
    let alive = true;
    const load = () => fetch("/api/dashboard/status").then((r) => (r.ok ? r.json() : null)).then((d) => alive && setStatus(d)).catch(() => alive && setStatus(null));
    load();
    const i = setInterval(load, 30000);
    return () => { alive = false; clearInterval(i); };
  }, []);
  useEffect(() => setQ(""), [pathname]);

  // a busca olha itens e abas, sem acento nem caixa
  const found = useMemo(() => {
    const s = fold(q.trim());
    if (!s) return null;
    return NAV.flatMap((g) => g.items.flatMap((i) => i.tabs.map((tab) => ({ href: tab.href, title: t(tab.title), parent: i.tabs.length > 1 ? t(i.title) : t(g.title) }))))
      .filter((x) => fold(`${x.title} ${x.parent}`).includes(s));
  }, [q, t]);
  const healthy = status?.system_health === "Healthy";

  return (
    <>
      {open && <div className="fixed inset-0 z-40 bg-black/60 lg:hidden" onClick={onClose} aria-hidden="true" />}
      <aside aria-label={t("Main navigation")} className={cn("fixed inset-y-0 left-0 z-50 flex w-60 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground transition-transform duration-200 ease-out motion-reduce:transition-none", open ? "translate-x-0" : "-translate-x-full lg:translate-x-0")}>
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-white/[0.06] px-4">
          <Link href="/" className={cn("flex items-center gap-2.5 rounded-md", focus)}>
            <span className="grid h-7 w-7 place-items-center rounded-lg border border-blue-500/30 bg-blue-500/15 text-blue-400">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="text-[15px] font-semibold tracking-tight">GateKeeper <span className="font-normal text-white/55">NGFW</span></span>
          </Link>
          <button onClick={onClose} className={cn("rounded p-1.5 text-white/70 hover:bg-white/10 lg:hidden", focus)} aria-label={t("Close menu")}><X className="h-5 w-5" /></button>
        </div>
        <div className="relative shrink-0 px-3 pb-2 pt-3">
          <Search className="pointer-events-none absolute left-5 top-[22px] h-3.5 w-3.5 text-white/45" aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Escape" && setQ("")} placeholder={t("Search the menu")} aria-label={t("Search the menu")}
            className="h-[34px] w-full rounded-lg border border-white/10 bg-white/[0.04] pl-8 pr-14 text-base text-white placeholder:text-white/45 transition-colors focus:border-blue-400/50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400 sm:text-[13px]" />
          <button type="button" onClick={() => window.dispatchEvent(new Event("gk:open-cmd"))} title="Ctrl+K" aria-label="Abrir busca rápida (Ctrl+K)"
            className="absolute right-[18px] top-[18px] hidden rounded border border-white/15 bg-white/[0.06] px-1.5 py-0.5 text-[10px] font-medium text-white/60 transition-colors hover:bg-white/10 hover:text-white sm:inline-block">Ctrl K</button>
        </div>

        <nav className="flex-1 overflow-y-auto pb-4" aria-label={t("Sections")}>
          {found ? (
            <ul className="px-3 pt-1">
              {found.map((f) => (
                <li key={f.href}><Link href={f.href} className={cn("block rounded px-2 py-1.5 text-[13px] hover:bg-white/10", focus)}>{f.title}<span className="block text-[11px] text-white/55">{f.parent}</span></Link></li>
              ))}
              {found.length === 0 && <li className="px-2 py-2 text-[13px] text-white/60">{t("Nothing found.")}</li>}
            </ul>
          ) : NAV.map((g) => (
            <div key={g.title} className="mt-3">
              <p className="px-4 pb-1 text-[11px] font-medium text-white/45">{t(g.title)}</p>
              <ul className="space-y-0.5">
                {g.items.map((i) => {
                  const active = here?.item === i;
                  return (
                    <li key={i.title}>
                      <Link href={i.tabs[0].href} aria-current={active ? "page" : undefined}
                        className={cn("mx-2 flex items-center gap-2.5 rounded-lg border px-2.5 py-[7px] text-[13px] transition-colors duration-150", active ? "border-blue-400/25 bg-blue-500/15 font-medium text-blue-100" : "border-transparent text-white/75 hover:bg-white/[0.06] hover:text-white", focus)}>
                        <i.icon className={cn("h-4 w-4 flex-none", active ? "text-blue-400" : "text-white/50")} aria-hidden="true" />{t(i.title)}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="flex shrink-0 items-center gap-2.5 border-t border-white/[0.08] px-4 py-3 text-xs">
          <span className={cn("h-2 w-2 flex-none rounded-full", healthy ? "gk-live-dot bg-emerald-400" : status ? "bg-amber-500" : "bg-slate-500")} aria-hidden="true" />
          <span className="min-w-0 flex-1 truncate text-white/85">{status ? (healthy ? t("System healthy") : t("System: {status}", { status: status.system_health ?? "" })) : t("No response from the backend")}</span>
          {status?.uptime && <span className="flex-none tabular-nums text-[10px] text-white/45">{status.uptime}</span>}
        </div>
      </aside>
    </>
  );
}
