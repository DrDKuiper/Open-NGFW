"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import ptBR from "@/lib/locales/pt-BR";

export type Locale = "pt-BR" | "en";
const STORAGE_KEY = "ngfw_locale";

type Ctx = { locale: Locale; setLocale: (l: Locale) => void; t: (key: string, vars?: Record<string, string | number>) => string };
const I18nContext = createContext<Ctx>({ locale: "pt-BR", setLocale: () => {}, t: (k) => k });

// Idioma padrão: português do Brasil. A escolha do usuário fica salva no navegador.
export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>("pt-BR");

  useEffect(() => {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "pt-BR") setLocaleState(saved);
  }, []);
  useEffect(() => { document.documentElement.lang = locale; }, [locale]);

  const setLocale = useCallback((l: Locale) => { setLocaleState(l); localStorage.setItem(STORAGE_KEY, l); }, []);
  const t = useCallback((key: string, vars?: Record<string, string | number>) => {
    let s = locale === "pt-BR" ? ptBR[key] ?? key : key;
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(String(v));
    return s;
  }, [locale]);

  const value = useMemo(() => ({ locale, setLocale, t }), [locale, setLocale, t]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export const useI18n = () => useContext(I18nContext);
