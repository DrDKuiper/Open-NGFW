import { NextRequest, NextResponse } from "next/server";

// Proxy do servidor: o navegador chama /api/... SEM token e este arquivo acrescenta o Bearer lido de OPEN_NGFW_API_TOKEN
// (variável de ambiente do processo do frontend, nunca enviada ao cliente). Antes o token ia embutido no JavaScript
// (NEXT_PUBLIC_API_TOKEN), ou seja, qualquer pessoa que abrisse a página o recebia.
export const dynamic = "force-dynamic";

const BACKEND = (process.env.OPEN_NGFW_BACKEND_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");
const PASS_HEADERS = ["content-type", "content-disposition", "cache-control", "x-content-type-options"];

async function proxy(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  const token = process.env.OPEN_NGFW_API_TOKEN || "";
  if (!token) {
    return NextResponse.json({ error: "OPEN_NGFW_API_TOKEN não está configurado no servidor do frontend" }, { status: 503 });
  }
  const { path } = await ctx.params;
  if (!path || path.some((p) => p === "." || p === ".." || p.includes("/") || p.includes("\\"))) {
    return NextResponse.json({ error: "Caminho inválido" }, { status: 400 });
  }
  const target = `${BACKEND}/api/${path.map(encodeURIComponent).join("/")}${new URL(req.url).search}`;

  const headers = new Headers();
  headers.set("Authorization", `Bearer ${token}`); // sempre o do servidor; qualquer Authorization do cliente é descartado
  const ct = req.headers.get("content-type");
  if (ct) headers.set("Content-Type", ct);
  const accept = req.headers.get("accept");
  if (accept) headers.set("Accept", accept);

const MAX_BODY_BYTES = 25 * 1024 * 1024;
  const hasBody = !["GET", "HEAD"].includes(req.method);
  let body: ArrayBuffer | undefined;
  if (hasBody) {
    const cl = Number(req.headers.get("content-length") || "0");
    if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) {
      return NextResponse.json({ error: "Corpo da requisição excede o limite (25 MB)" }, { status: 413 });
    }
    body = await req.arrayBuffer();
    if (body.byteLength > MAX_BODY_BYTES) {
      return NextResponse.json({ error: "Corpo da requisição excede o limite (25 MB)" }, { status: 413 });
    }
  }
  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method: req.method,
      headers,
      body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(45_000),
    });
  } catch {
    return NextResponse.json({ error: "Backend indisponível" }, { status: 502 });
  }
  const out = new Headers();
  for (const h of PASS_HEADERS) {
    const v = upstream.headers.get(h);
    if (v) out.set(h, v);
  }
  return new NextResponse(upstream.body, { status: upstream.status, headers: out });
}

export { proxy as GET, proxy as POST, proxy as PUT, proxy as DELETE, proxy as PATCH };
