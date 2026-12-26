/** @type {import('next').NextConfig} */
// O build agora FALHA em erro de tipo (antes: ignoreBuildErrors/ignoreDuringBuilds escondiam 42 erros, incluindo
// páginas que quebravam por import faltando). As chamadas /api/* são tratadas por app/api/[...path]/route.ts,
// que acrescenta o token no servidor; o rewrite antigo para localhost:3000 foi removido.
// O WAF publica o painel em https://<waf>/gateway; o gk-server.js leva os endereços antigos (sem o prefixo) para cá.
const BASE = "/gateway";

const nextConfig = {
  basePath: BASE,
  env: { GK_BASE: BASE },
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "same-origin" },
          { key: "Content-Security-Policy", value: "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'" },
        ],
      },
    ];
  },
};

module.exports = nextConfig;
