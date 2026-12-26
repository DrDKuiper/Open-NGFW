"use client";

import { BASE } from "@/lib/base";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Menu, Moon, Search, Shield, Sun, User as UserIcon, ChevronDown, FileText, Database, Wifi, Languages, LogOut } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { locate } from "@/lib/nav";

const menu = [
  { title: "Log viewer", href: "/logs", icon: FileText },
  { title: "SIEM Integration", href: "/siem-integration", icon: Wifi },
  { title: "Backup and restore", href: "/system/backup", icon: Database },
];

export default function Header({ onMenu }: { onMenu: () => void }) {
  const { t, locale, setLocale } = useI18n();
  const pathname = usePathname();
  const router = useRouter();
  const [dark, setDark] = useState(false);
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const stored = localStorage.getItem("theme");
    const isDark = stored ? stored === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
    setDark(isDark);
    document.documentElement.classList.toggle("dark", isDark);
  }, []);

  useEffect(() => {
    const close = (e: MouseEvent) => box.current && !box.current.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);
  useEffect(() => setOpen(false), [pathname]);

  const toggle = () => {
    const next = !dark;
    setDark(next);
    localStorage.setItem("theme", next ? "dark" : "light");
    document.documentElement.classList.toggle("dark", next);
  };

  const here = locate(pathname);
  const btn = "rounded-md p-2 text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary";

  return (
    <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-border bg-card/85 px-4 backdrop-blur-md sm:px-6">
      <button onClick={onMenu} className={`${btn} lg:hidden`} aria-label={t("Open menu")}>
        <Menu className="h-5 w-5" />
      </button>
      <Link href="/" className="flex items-center gap-2 lg:hidden">
        <Shield className="h-5 w-5 text-primary" />
        <span className="font-semibold tracking-tight">GateKeeper</span>
      </Link>
      {here && (
        <p className="hidden min-w-0 truncate text-[13px] text-muted-foreground sm:block">
          {t(here.group.title)} <span aria-hidden="true" className="mx-1 text-border">/</span> <span className="font-medium text-foreground">{t(here.item.title)}</span>
        </p>
      )}

      <div className="ml-auto flex items-center gap-1.5">
        <button
          type="button"
          onClick={() => window.dispatchEvent(new Event("gk:open-cmd"))}
          className="hidden h-8 items-center gap-2 rounded-lg border border-border bg-muted/50 px-2.5 text-xs text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground md:flex"
          aria-label="Abrir busca rápida"
        >
          <Search className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{locale === "pt-BR" ? "Buscar…" : "Search…"}</span>
          <kbd className="rounded border border-border bg-background px-1 py-0.5 text-[10px] font-medium">Ctrl K</kbd>
        </button>
        <span className="hidden items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-700 dark:text-emerald-300 sm:inline-flex">
          <span className="gk-live-dot h-1.5 w-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
          {locale === "pt-BR" ? "Ao vivo" : "Live"}
        </span>
        <button onClick={() => setLocale(locale === "pt-BR" ? "en" : "pt-BR")} className={`${btn} flex items-center gap-1.5 text-xs font-medium`} aria-label={t("Language")} title={t("Language")}>
          <Languages className="h-4 w-4" />
          {locale === "pt-BR" ? "PT" : "EN"}
        </button>
        <button onClick={toggle} className={btn} aria-label={dark ? t("Use light theme") : t("Use dark theme")}>
          {dark ? <Sun className="h-5 w-5" /> : <Moon className="h-5 w-5" />}
        </button>
        <div className="relative" ref={box}>
          <button onClick={() => setOpen(!open)} className={`${btn} flex items-center gap-1`} aria-label={t("User menu")} aria-expanded={open}>
            <UserIcon className="h-5 w-5" />
            <ChevronDown className="h-3 w-3" />
          </button>
          {open && (
            <div className="absolute right-0 mt-2 w-60 rounded-xl border border-border bg-popover p-1.5 shadow-lg">
              {menu.map((m) => (
                <button key={m.href} onClick={() => router.push(m.href)} className="flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm hover:bg-accent">
                  <m.icon className="h-4 w-4 text-muted-foreground" />
                  {t(m.title)}
                </button>
              ))}
              <form method="post" action={`${BASE}/auth/logout`} className="mt-1 border-t border-border pt-1">
                <button type="submit" className="flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm text-red-700 hover:bg-accent dark:text-red-400">
                  <LogOut className="h-4 w-4" />
                  {t("Sign out")}
                </button>
              </form>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
