import { NextRequest, NextResponse } from "next/server";
import { BASE } from "@/lib/base";
import { SESSION_COOKIE, readSession, safeEqual, uiCredentials } from "@/lib/session";

// Portão de autenticação para toda a interface e para o proxy /api.
// - Navegador: sessão por cookie, criada na tela /login. Sem sessão, páginas redirecionam para /login e /api responde 401.
// - Scripts: HTTP Basic com as mesmas credenciais continua aceito (sem o popup do navegador, que não é mais pedido).
// Falha FECHADA: sem OPEN_NGFW_UI_USER e OPEN_NGFW_UI_PASSWORD configurados, nada é servido.

const PUBLIC = ["/login", "/auth/login"];

function basicOk(req: NextRequest, user: string, pass: string): boolean {
  if (process.env.OPEN_NGFW_ALLOW_BASIC_AUTH !== "1") return false;
  const h = req.headers.get("authorization") || "";
  if (!h.startsWith("Basic ")) return false;
  try {
    const raw = atob(h.slice(6));
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    const decoded = new TextDecoder().decode(bytes);
    const idx = decoded.indexOf(":");
    if (idx < 0) return false;
    const okUser = safeEqual(decoded.slice(0, idx), user);
    const okPass = safeEqual(decoded.slice(idx + 1), pass);
    return okUser && okPass;
  } catch {
    return false; // cabeçalho malformado
  }
}

// Requisições que alteram estado precisam vir da própria origem (defesa contra CSRF, junto com SameSite=Strict).
function sameOrigin(req: NextRequest): boolean {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return true;
  const origin = req.headers.get("origin");
  if (origin) {
    try {
      const host = req.headers.get("host") || "";
      const proto = req.headers.get("x-forwarded-proto") === "https" ? "https:" : req.nextUrl.protocol;
      return new URL(origin).origin === `${proto}//${host}`;
    } catch {
      return false;
    }
  }
  const site = req.headers.get("sec-fetch-site");
  return !site || site === "same-origin" || site === "none";
}

export async function middleware(req: NextRequest) {
  const { user, pass } = uiCredentials();
  if (!user || !pass) {
    return new NextResponse("Interface bloqueada: defina OPEN_NGFW_UI_USER e OPEN_NGFW_UI_PASSWORD.", { status: 503 });
  }
  const { pathname, search } = req.nextUrl;

  if (!sameOrigin(req)) return NextResponse.json({ error: "Origem não permitida" }, { status: 403 });
  if (PUBLIC.includes(pathname)) return NextResponse.next();

  if (await readSession(req.cookies.get(SESSION_COOKIE)?.value)) return NextResponse.next();
  if (basicOk(req, user, pass)) return NextResponse.next();

  if (pathname.startsWith("/api/") || pathname.startsWith("/auth/") || pathname.startsWith("/fix/") || pathname.startsWith("/intel/")) {
    return NextResponse.json({ error: "Sessão expirada ou ausente. Entre novamente." }, { status: 401 });
  }
  // A URL de destino usa o Host que o navegador enviou: o req.nextUrl do Next traz "localhost" quando o servidor
  // escuta num IP específico, e o middleware não aceita Location relativo.
  const to = pathname === "/" ? "/login" : `/login?next=${encodeURIComponent(pathname + search)}`;
  const host = req.headers.get("host") || "";
  const base = /^[A-Za-z0-9.\-]+(:\d{1,5})?$|^\[[0-9A-Fa-f:.]+\](:\d{1,5})?$/.test(host) ? `${req.nextUrl.protocol}//${host}` : req.nextUrl.origin;
  return NextResponse.redirect(new URL(BASE + to, base), 307);
}

// "/" separado: com basePath, a expressão não casa com a raiz e a página inicial sairia sem exigir sessão
export const config = { matcher: ["/", "/((?!_next/static|_next/image|favicon.ico|icon.svg).*)"] };
