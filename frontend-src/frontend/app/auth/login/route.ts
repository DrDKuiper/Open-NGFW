import { NextRequest, NextResponse } from "next/server";
import { SESSION_COOKIE, SESSION_TTL_SEC, createSession, safeEqual, safeNext, uiCredentials } from "@/lib/session";

import { cookiePath } from "@/lib/base";
import { panelLog } from "@/lib/panel-log";

export const dynamic = "force-dynamic";

// Limite de tentativas por IP: 5 falhas em 10 minutos bloqueiam novas tentativas até a janela passar.
// Fica em memória do processo (um só processo do frontend); reiniciar o serviço zera a contagem.
const WINDOW_MS = 10 * 60 * 1000;
const MAX_FAILS = 5;
const fails = new Map<string, { n: number; since: number }>();

// Limite GLOBAL: o Next repassa o X-Forwarded-For do cliente sem acrescentar o IP real, e as rotas não têm acesso ao
// endereço da conexão. Então o limite por IP pode ser driblado trocando o cabeçalho; este teto vale para todas as
// origens juntas e impede força bruta mesmo assim. Durante um ataque o login fica bloqueado para todos até a janela
// passar (ou até reiniciar o ngfw-frontend), um preço aceitável num painel restrito à rede interna.
const MAX_GLOBAL_FAILS = 20;
let globalFails: number[] = [];

function globallyBlocked(): boolean {
  const cut = Date.now() - WINDOW_MS;
  globalFails = globalFails.filter((t) => t > cut);
  return globalFails.length >= MAX_GLOBAL_FAILS;
}

function clientIp(req: NextRequest): string {
  // Só agrupa tentativas de clientes que não forjam o cabeçalho; a proteção real é o teto global acima.
  const xff = req.headers.get("x-forwarded-for") || "";
  return xff.split(",").pop()?.trim() || "local";
}

function blockedFor(ip: string): number {
  const f = fails.get(ip);
  if (!f) return 0;
  const left = f.since + WINDOW_MS - Date.now();
  if (left <= 0) {
    fails.delete(ip);
    return 0;
  }
  return f.n >= MAX_FAILS ? Math.ceil(left / 1000) : 0;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function POST(req: NextRequest) {
  const ip = clientIp(req);
  if (blockedFor(ip) || globallyBlocked()) {
    await panelLog({ event: "login_blocked", ip });
    return NextResponse.json({ error: "blocked" }, { status: 429 }); // sem Retry-After: não anuncia quanto falta
  }

  let username = "";
  let password = "";
  let next = "/";
  try {
    const body = (await req.json()) as { username?: unknown; password?: unknown; next?: unknown };
    username = typeof body.username === "string" ? body.username.slice(0, 128) : "";
    password = typeof body.password === "string" ? body.password.slice(0, 256) : "";
    next = typeof body.next === "string" ? body.next : "/";
  } catch {
    return NextResponse.json({ error: "bad_request" }, { status: 400 });
  }

  const { user, pass } = uiCredentials();
  const okUser = safeEqual(username, user);
  const okPass = safeEqual(password, pass);
  const token = okUser && okPass ? await createSession(user) : null;

  if (!token) {
    const f = fails.get(ip);
    if (f && f.since + WINDOW_MS > Date.now()) f.n++;
    else fails.set(ip, { n: 1, since: Date.now() });
    globalFails.push(Date.now());
    await panelLog({ event: "login_fail", ip });
    await sleep(400 + Math.floor(Math.random() * 300)); // atrasa tentativas automáticas
    return NextResponse.json({ error: "invalid" }, { status: 401 });
  }

  fails.delete(ip);
  await panelLog({ event: "login_ok", ip, user });
  const res = NextResponse.json({ ok: true, next: safeNext(next) });
  res.cookies.set(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: "strict",
    path: cookiePath(req.headers),
    maxAge: SESSION_TTL_SEC,
    // o painel roda em HTTP na rede interna; com HTTPS na frente, o cookie passa a exigir conexão segura
    secure: req.nextUrl.protocol === "https:" || req.headers.get("x-forwarded-proto") === "https",
  });
  return res;
}
