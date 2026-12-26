// Sessão da interface: cookie HttpOnly com conteúdo assinado (HMAC-SHA256). Funciona no middleware (Edge) e nas rotas (Node),
// porque usa só Web Crypto. Não há estado no servidor: a validade vem da assinatura e do campo "exp".
//
// Chave: OPEN_NGFW_UI_SESSION_SECRET, se definida; senão é derivada do token da API + senha da interface. Assim nenhuma
// variável nova é obrigatória, e trocar a senha da interface encerra todas as sessões abertas.

export const SESSION_COOKIE = "ngfw_session";
export const SESSION_TTL_SEC = 8 * 60 * 60; // 8 horas

const enc = new TextEncoder();

export function uiCredentials() {
  return { user: process.env.OPEN_NGFW_UI_USER || "", pass: process.env.OPEN_NGFW_UI_PASSWORD || "" };
}

// Comparação em tempo constante (não vaza, pelo tempo de resposta, quantos caracteres coincidem).
export function safeEqual(a: string, b: string): boolean {
  const ea = enc.encode(a);
  const eb = enc.encode(b);
  let diff = ea.length ^ eb.length;
  const n = Math.max(ea.length, eb.length);
  for (let i = 0; i < n; i++) diff |= (ea[i] ?? 0) ^ (eb[i] ?? 0);
  return diff === 0;
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function key(): Promise<CryptoKey | null> {
  const { pass } = uiCredentials();
  const base = process.env.OPEN_NGFW_UI_SESSION_SECRET || `${process.env.OPEN_NGFW_API_TOKEN || ""}|${pass}`;
  if (!pass || base.length < 16) return null; // sem segredo suficiente, nenhuma sessão é emitida nem aceita
  const raw = await crypto.subtle.digest("SHA-256", enc.encode(`open-ngfw-ui-session|${base}`));
  return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

export async function createSession(user: string): Promise<string | null> {
  const k = await key();
  if (!k) return null;
  const body = b64url(enc.encode(JSON.stringify({ u: user, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC })));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(body)));
  return `${body}.${b64url(sig)}`;
}

// Devolve o usuário da sessão, ou null se o cookie for inválido, adulterado ou expirado.
export async function readSession(token: string | undefined): Promise<string | null> {
  if (!token || token.length > 1024) return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const k = await key();
  if (!k) return null;
  try {
    const body = token.slice(0, dot);
    const ok = await crypto.subtle.verify("HMAC", k, fromB64url(token.slice(dot + 1)), enc.encode(body));
    if (!ok) return null;
    const p = JSON.parse(new TextDecoder().decode(fromB64url(body))) as { u?: unknown; exp?: unknown };
    if (typeof p.u !== "string" || typeof p.exp !== "number" || p.exp < Date.now() / 1000) return null;
    // a sessão vale só para o usuário configurado agora
    return safeEqual(p.u, uiCredentials().user) ? p.u : null;
  } catch {
    return null;
  }
}

// Destino após o login: só caminhos internos ("/x"), nunca "//host", caracteres de controle ou URL absoluta.
export function safeNext(next: string | null | undefined): string {
  if (!next || /[\x00-\x1f\x7f\\]/.test(next) || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/login")) return "/";
  try {
    const u = new URL(next, "http://local.invalid");
    if (u.origin !== "http://local.invalid" || u.pathname.startsWith("/login")) return "/";
    return u.pathname + u.search + u.hash;
  } catch {
    return "/";
  }
}
