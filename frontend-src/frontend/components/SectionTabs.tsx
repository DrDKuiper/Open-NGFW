"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { locate } from "@/lib/nav";

// Abas da seção atual (só quando ela tem mais de uma página).
export default function SectionTabs() {
  const { t } = useI18n();
  const pathname = usePathname();
  const here = locate(pathname);
  const router = useRouter();
  if (!here || here.item.tabs.length < 2) return null;
  const many = here.item.tabs.length > 3;
  return (
    <nav aria-label={t(here.item.title)} className="mb-5 border-b border-border">
      {/* celular: lista de escolha; telas maiores: abas limpas sublinhadas */}
      {many && <select aria-label={t(here.item.title)} className="mb-2 h-10 w-full rounded-lg border border-border bg-card px-3 text-base font-medium sm:hidden" value={here.tab.href} onChange={(e) => router.push(e.target.value)}>{here.item.tabs.map((tab) => <option key={tab.href} value={tab.href}>{t(tab.title)}</option>)}</select>}
      <ul className={cn("-mb-px flex-wrap gap-1", many ? "hidden sm:flex" : "flex")}>
        {here.item.tabs.map((tab) => {
          const on = tab === here.tab;
          return (
            <li key={tab.href}>
              <Link href={tab.href} aria-current={on ? "page" : undefined}
                className={cn(
                  "block whitespace-nowrap border-b-2 px-3.5 py-2 text-[13px] transition-colors duration-150 focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary",
                  on
                    ? "border-primary bg-primary/10 font-semibold text-primary"
                    : "border-transparent font-medium text-muted-foreground hover:bg-muted/60 hover:text-foreground",
                )}>{t(tab.title)}</Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
