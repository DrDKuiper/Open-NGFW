"use client";

import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import Sidebar from "@/components/Sidebar";
import Header from "@/components/Header";
import SectionTabs from "@/components/SectionTabs";
import FixBanner from "@/components/FixBanner";
import CommandPalette from "@/components/CommandPalette";
import ResponsiveTables from "@/components/ResponsiveTables";
import { isImplemented } from "@/lib/implemented";
import { useI18n } from "@/lib/i18n";

// Estrutura única da aplicação: menu lateral fixo a partir de 1024px; abaixo disso vira gaveta aberta pelo botão do cabeçalho.
export default function AppShell({ children }: { children: React.ReactNode }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const pathname = usePathname();
  const { t } = useI18n();

  useEffect(() => setMenuOpen(false), [pathname]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenuOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // a tela de login ocupa a página inteira, sem menu nem cabeçalho
  if (pathname === "/login") return <>{children}</>;

  return (
    <div className="min-h-screen bg-background">
      <ResponsiveTables />
      <CommandPalette />
      <Sidebar open={menuOpen} onClose={() => setMenuOpen(false)} />
      <div className="lg:pl-60">
        <Header onMenu={() => setMenuOpen(true)} />
        <main className="mx-auto w-full max-w-[1760px] px-4 pb-12 pt-5 sm:px-6">
          <SectionTabs />
          <FixBanner />
          {!isImplemented(pathname) && (
            <div role="note" className="mb-6 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">
              <strong className="font-semibold">{t("Demo screen.")}</strong> {t("The data and buttons on this page are examples and are not connected to the backend yet.")}
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
