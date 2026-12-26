"use client";

import { BASE } from "@/lib/base";
import { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { AlertTriangle, Eye, EyeOff, Languages, Loader2, Lock, LogIn, Moon, Sun, User } from "lucide-react";
import { useI18n } from "@/lib/i18n";

// Tela de login do painel. Fica fora do AppShell (sem menu nem cabeçalho) e usa os tokens do design system em globals.css.
export default function LoginPage() {
  return (
    <Suspense fallback={null}>
      <Login />
    </Suspense>
  );
}

type Err = "invalid" | "blocked" | "network" | null;

function Login() {
  const { t, locale, setLocale } = useI18n();
  const params = useSearchParams();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [caps, setCaps] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<Err>(null);
  const [dark, setDark] = useState(false);
  const passRef = useRef<HTMLInputElement>(null);

  // mesmo tema escolhido no painel (Header grava em localStorage "theme")
  useEffect(() => {
    const stored = localStorage.getItem("theme");
    const isDark = stored ? stored === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
    setDark(isDark);
    document.documentElement.classList.toggle("dark", isDark);
  }, []);

  const toggleTheme = () => {
    const next = !dark;
    setDark(next);
    localStorage.setItem("theme", next ? "dark" : "light");
    document.documentElement.classList.toggle("dark", next);
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErr(null);
    try {
      const r = await fetch("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, next: params.get("next") || "/" }),
      });
      const data = (await r.json().catch(() => ({}))) as { next?: string };
      if (r.ok) {
        window.location.assign(BASE + (data.next || "/")); // recarga completa: o painel inteiro passa pelo middleware já com o cookie
        return;
      }
      // mensagens genéricas: não revelam limite de tentativas nem duração do bloqueio
      if (r.status === 429) setErr("blocked");
      else if (r.status === 401) {
        setErr("invalid");
        setPassword("");
        passRef.current?.focus();
      } else setErr("network");
    } catch {
      setErr("network");
    } finally {
      setBusy(false);
    }
  };

  const btn = "flex h-11 items-center gap-1.5 rounded-md px-3 text-sm font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary";
  const field = "h-11 w-full rounded-md border border-input bg-background pl-10 pr-3 text-base text-foreground placeholder:text-muted-foreground transition-colors focus-visible:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40 disabled:opacity-60";

  return (
    <div className="grid min-h-screen bg-background lg:grid-cols-[minmax(0,11fr)_minmax(0,9fr)]">
      {/* ---- lado da ilustração ---- */}
      <section className="relative flex min-h-[260px] flex-col overflow-hidden bg-[hsl(var(--sidebar))] text-[hsl(var(--sidebar-foreground))] lg:min-h-screen">
        <div className="relative z-10 flex items-center gap-3 px-6 pt-6 sm:px-10 sm:pt-8">
          <span className="grid h-10 w-10 place-items-center rounded-lg bg-primary text-primary-foreground">
            <ShieldMark className="h-6 w-6" />
          </span>
          <div className="leading-tight">
            <p className="text-lg font-semibold tracking-tight">GateKeeper NGFW</p>
            <p className="text-sm text-slate-400">{t("Next-generation firewall")}</p>
          </div>
        </div>
        <div className="relative flex flex-1 items-center justify-center px-4 py-4 lg:px-10 lg:pb-16">
          <Gateway t={t} />
        </div>
      </section>

      {/* ---- formulário ---- */}
      <section className="flex flex-col px-4 pb-8 sm:px-10">
        <div className="flex justify-end gap-1 pt-3">
          <button type="button" onClick={() => setLocale(locale === "pt-BR" ? "en" : "pt-BR")} className={btn} aria-label={t("Language")}>
            <Languages className="h-4 w-4" />
            {locale === "pt-BR" ? "PT" : "EN"}
          </button>
          <button type="button" onClick={toggleTheme} className={btn} aria-label={dark ? t("Use light theme") : t("Use dark theme")}>
            {dark ? <Sun className="h-5 w-5" /> : <Moon className="h-5 w-5" />}
          </button>
        </div>

        <div className="mx-auto flex w-full max-w-[400px] flex-1 flex-col justify-center py-8">
          <h1 className="text-[32px] font-semibold leading-[1.1] tracking-tight text-foreground sm:text-4xl">{t("Sign in to the panel")}</h1>
          <p className="mt-3 text-base text-muted-foreground">
            {t("Restricted access")}
          </p>

          {params.get("saiu") === "1" && !err && (
            <p role="status" className="mt-6 rounded-lg border border-border bg-muted px-4 py-3 text-sm text-foreground">
              {t("You have signed out.")}
            </p>
          )}

          {err && (
            <div role="alert" className="mt-6 flex gap-3 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-800 dark:text-red-300">
              <AlertTriangle className="mt-0.5 h-4 w-4 flex-none" />
              <div>
                {err === "invalid" && <p className="font-medium">{t("Incorrect username or password.")}</p>}
                {err === "blocked" && <p className="font-medium">{t("Access temporarily blocked. Try again later.")}</p>}
                {err === "network" && <p className="font-medium">{t("Could not reach the panel server. Check the connection and try again.")}</p>}
              </div>
            </div>
          )}

          <form onSubmit={submit} className="mt-8 space-y-5" noValidate>
            <div>
              <label htmlFor="login-user" className="mb-2 block text-sm font-medium text-foreground">{t("Username")}</label>
              <div className="relative">
                <User className="pointer-events-none absolute left-3 top-1/2 h-5 w-5 -translate-y-1/2 text-muted-foreground" />
                <input
                  id="login-user"
                  name="username"
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  autoFocus
                  required
                  disabled={busy}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className={field}
                />
              </div>
            </div>

            <div>
              <label htmlFor="login-pass" className="mb-2 block text-sm font-medium text-foreground">{t("Password")}</label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-1/2 h-5 w-5 -translate-y-1/2 text-muted-foreground" />
                <input
                  id="login-pass"
                  ref={passRef}
                  name="password"
                  type={show ? "text" : "password"}
                  autoComplete="current-password"
                  required
                  disabled={busy}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyUp={(e) => setCaps(e.getModifierState("CapsLock"))}
                  onBlur={() => setCaps(false)}
                  className={`${field} pr-12`}
                />
                <button
                  type="button"
                  onClick={() => setShow(!show)}
                  className="absolute right-0 top-0 grid h-11 w-11 place-items-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"
                  aria-label={show ? t("Hide password") : t("Show password")}
                  aria-pressed={show}
                >
                  {show ? <EyeOff className="h-5 w-5" /> : <Eye className="h-5 w-5" />}
                </button>
              </div>
              {caps && <p className="mt-2 text-sm text-amber-700 dark:text-amber-400">{t("Caps Lock is on.")}</p>}
            </div>

            <button
              type="submit"
              disabled={busy || !username || !password}
              className="flex h-12 w-full items-center justify-center gap-2 rounded-md bg-primary text-base font-semibold text-primary-foreground transition-colors hover:bg-[hsl(var(--primary-hover))] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-50"
            >
              {busy ? <Loader2 className="h-5 w-5 animate-spin motion-reduce:animate-none" /> : <LogIn className="h-5 w-5" />}
              {busy ? t("Signing in…") : t("Sign in")}
            </button>
          </form>

        </div>
      </section>
    </div>
  );
}

function ShieldMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 2.5 4 5.5v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10v-6l-8-3Z" />
      <path d="m8.5 12 2.5 2.5 4.5-5" />
    </svg>
  );
}

// Ilustração: internet (WAN) em cima, o gateway filtrando no meio, a rede interna (LAN) embaixo.
// Luz vinda da esquerda; pacotes descem pelas linhas, um deles (vermelho) para no escudo.
function Gateway({ t }: { t: (k: string) => string }) {
  const lanX = [110, 240, 370];
  return (
    <svg viewBox="0 0 480 400" className="h-auto w-full max-w-[520px] max-h-[44vh] lg:max-h-[60vh]" role="img" aria-label={t("Diagram: internet, gateway and internal network")}>
      <defs>
        <linearGradient id="lg-shield" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#3b82f6" />
          <stop offset="1" stopColor="#1d4ed8" />
        </linearGradient>
        <linearGradient id="lg-globe" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#334155" />
          <stop offset="1" stopColor="#1e293b" />
        </linearGradient>
        <linearGradient id="lg-glow" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#2563eb" stopOpacity=".35" />
          <stop offset="1" stopColor="#2563eb" stopOpacity="0" />
        </linearGradient>
        <clipPath id="cp-shield">
          <path d="M240 128 182 150v46c0 38 25 65 58 76 33-11 58-38 58-76v-46l-58-22Z" />
        </clipPath>
      </defs>

      {/* grade de fundo, camada mais distante */}
      <g stroke="#94a3b8" strokeOpacity=".08">
        {[40, 100, 160, 220, 280, 340].map((y) => <line key={`h${y}`} x1="0" x2="480" y1={y} y2={y} />)}
        {[60, 140, 220, 300, 380, 460].map((x) => <line key={`v${x}`} y1="0" y2="400" x1={x} x2={x} />)}
      </g>

      {/* internet */}
      <ellipse cx="248" cy="92" rx="54" ry="8" fill="#020617" opacity=".5" />
      <circle cx="240" cy="54" r="34" fill="url(#lg-globe)" />
      <path d="M240 20a34 34 0 0 0 0 68" fill="#475569" opacity=".55" />
      <g fill="none" stroke="#94a3b8" strokeWidth="1.5" opacity=".8">
        <ellipse cx="240" cy="54" rx="14" ry="34" />
        <line x1="206" y1="54" x2="274" y2="54" />
        <path d="M212 36h56M212 72h56" />
      </g>
      <text x="290" y="50" fill="#cbd5e1" fontSize="14" fontWeight="600">Internet</text>
      <text x="290" y="68" fill="#64748b" fontSize="12">WAN</text>

      {/* linhas de tráfego WAN -> gateway */}
      <g stroke="#475569" strokeWidth="2" strokeDasharray="4 6">
        <line x1="222" y1="90" x2="222" y2="136" />
        <line x1="240" y1="90" x2="240" y2="128" />
        <line x1="258" y1="90" x2="258" y2="136" />
      </g>

      {/* brilho atrás do escudo */}
      <ellipse cx="240" cy="210" rx="120" ry="90" fill="url(#lg-glow)" />
      {/* sombra projetada */}
      <ellipse cx="252" cy="286" rx="62" ry="9" fill="#020617" opacity=".55" />

      {/* escudo: base, plano de sombra à direita recortado nele, borda iluminada à esquerda */}
      <path d="M240 128 182 150v46c0 38 25 65 58 76 33-11 58-38 58-76v-46l-58-22Z" fill="url(#lg-shield)" />
      <rect x="240" y="120" width="70" height="160" fill="#1e3a8a" opacity=".45" clipPath="url(#cp-shield)" />
      <path d="M240 128 182 150v46c0 38 25 65 58 76" fill="none" stroke="#93c5fd" strokeWidth="2" strokeOpacity=".8" />
      <path d="m220 200 14 14 26-28" fill="none" stroke="#fff" strokeWidth="7" strokeLinecap="round" strokeLinejoin="round" />

      {/* pacote bloqueado */}
      <g>
        <circle cx="300" cy="132" r="11" fill="#dc2626" />
        <path d="m295 127 10 10m0-10-10 10" stroke="#fff" strokeWidth="2.5" strokeLinecap="round" />
        <text x="318" y="136" fill="#fca5a5" fontSize="12" fontWeight="600">{t("blocked")}</text>
      </g>
      <text x="240" y="306" fill="#e2e8f0" fontSize="14" fontWeight="600" textAnchor="middle">GateKeeper NGFW</text>

      {/* barramento LAN */}
      <g stroke="#475569" strokeWidth="2">
        <line x1="240" y1="312" x2="240" y2="330" />
        <line x1={lanX[0]} y1="330" x2={lanX[2]} y2="330" />
        {lanX.map((x) => <line key={`d${x}`} x1={x} y1="330" x2={x} y2="344" />)}
      </g>

      {/* dispositivos da rede interna */}
      {lanX.map((x, i) => (
        <g key={`n${x}`}>
          <ellipse cx={x + 4} cy="388" rx="30" ry="4" fill="#020617" opacity=".5" />
          <rect x={x - 26} y="344" width="52" height="40" rx="6" fill="#334155" />
          <rect x={x - 26} y="344" width="52" height="40" rx="6" fill="none" stroke="#64748b" />
          <rect x={x} y="344" width="26" height="40" rx="6" fill="#1e293b" opacity=".5" />
          {i === 0 && [354, 364, 374].map((y) => <rect key={y} x={x - 18} y={y} width="36" height="5" rx="1.5" fill="#22c55e" opacity={y === 354 ? 1 : 0.5} />)}
          {i === 1 && <rect x={x - 18} y="352" width="36" height="22" rx="2" fill="#0f172a" stroke="#38bdf8" strokeOpacity=".6" />}
          {i === 2 && <rect x={x - 18} y="352" width="36" height="18" rx="2" fill="#0f172a" stroke="#38bdf8" strokeOpacity=".6" />}
        </g>
      ))}
      <text x="398" y="358" fill="#cbd5e1" fontSize="13" fontWeight="600">LAN</text>
      <text x="398" y="374" fill="#64748b" fontSize="12">{t("internal")}</text>

      {/* pacotes em movimento (sem filtro/blend; parados se o usuário pedir menos movimento) */}
      <g className="motion-reduce:hidden">
        <circle r="4" fill="#38bdf8" cx="222">
          <animate attributeName="cy" values="92;136" dur="1.8s" repeatCount="indefinite" />
        </circle>
        <circle r="4" fill="#38bdf8" cx="258">
          <animate attributeName="cy" values="92;136" dur="1.8s" begin=".9s" repeatCount="indefinite" />
        </circle>
        <circle r="4" fill="#4ade80" cx="240">
          <animate attributeName="cy" values="312;330" dur="1.2s" repeatCount="indefinite" />
        </circle>
      </g>
    </svg>
  );
}
