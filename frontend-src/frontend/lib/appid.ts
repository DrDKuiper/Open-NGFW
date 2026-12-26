// Classificação App-ID L7 (SNI / hostname HTTP / CONNECT) — sem MITM invasivo.
export type AppRisk = "low" | "medium" | "high";
export type AppMatch = { app: string; category: string; risk: AppRisk };

const RULES: [RegExp, AppMatch][] = [
  // Acesso remoto (alto risco de shadow IT / persistência)
  [/(?:^|\.)anydesk\.com$/i, { app: "AnyDesk", category: "Acesso remoto", risk: "high" }],
  [/(?:^|\.)teamviewer\.com$/i, { app: "TeamViewer", category: "Acesso remoto", risk: "high" }],
  [/(?:^|\.)rustdesk\.com$/i, { app: "RustDesk", category: "Acesso remoto", risk: "high" }],
  [/(?:^|\.)parsec\.app$/i, { app: "Parsec", category: "Acesso remoto", risk: "medium" }],
  [/(?:^|\.)remotedesktop\.google\.com$/i, { app: "Chrome Remote Desktop", category: "Acesso remoto", risk: "high" }],
  // Evasão / DoH / VPN
  [/(?:^|\.)cloudflare-dns\.com$|^(?:1\.1\.1\.1|1\.0\.0\.1)$/i, { app: "Cloudflare DoH", category: "DNS cifrado / Evasão", risk: "medium" }],
  [/(?:^|\.)dns\.google$|^(?:8\.8\.8\.8|8\.8\.4\.4)$/i, { app: "Google DoH", category: "DNS cifrado / Evasão", risk: "medium" }],
  [/(?:^|\.)dns\.quad9\.net$/i, { app: "Quad9 DoH", category: "DNS cifrado / Evasão", risk: "medium" }],
  [/(?:^|\.)dns\.nextdns\.io$|(?:^|\.)nextdns\.io$/i, { app: "NextDNS", category: "DNS cifrado / Evasão", risk: "medium" }],
  [/(?:^|\.)dns\.adguard(?:-dns)?\.com$/i, { app: "AdGuard DoH", category: "DNS cifrado / Evasão", risk: "medium" }],
  [/(?:^|\.)(?:nordvpn|protonvpn|expressvpn|surfshark|mullvad)\.(?:com|net)$/i, { app: "VPN comercial", category: "VPN / Evasão", risk: "high" }],
  [/(?:^|\.)tailscale\.(?:com|io)$/i, { app: "Tailscale", category: "VPN / Evasão", risk: "low" }],
  [/(?:^|\.)torproject\.org$/i, { app: "Tor", category: "VPN / Evasão", risk: "high" }],
  // IA Generativa
  [/(?:^|\.)(?:chatgpt\.com|openai\.com|oaistatic\.com)$/i, { app: "ChatGPT / OpenAI", category: "IA Generativa", risk: "medium" }],
  [/(?:^|\.)(?:claude\.ai|anthropic\.com)$/i, { app: "Claude / Anthropic", category: "IA Generativa", risk: "medium" }],
  [/(?:^|\.)gemini\.google\.com$|(?:^|\.)generativelanguage\.googleapis\.com$/i, { app: "Gemini", category: "IA Generativa", risk: "medium" }],
  [/(?:^|\.)copilot\.microsoft\.com$/i, { app: "Microsoft Copilot", category: "IA Generativa", risk: "low" }],
  [/(?:^|\.)perplexity\.ai$/i, { app: "Perplexity", category: "IA Generativa", risk: "medium" }],
  [/(?:^|\.)midjourney\.com$/i, { app: "Midjourney", category: "IA Generativa", risk: "low" }],
  // Mensageria & Reuniões
  [/(?:^|\.)(?:whatsapp\.com|whatsapp\.net)$/i, { app: "WhatsApp", category: "Mensageria", risk: "low" }],
  [/(?:^|\.)(?:telegram\.org|t\.me|tdesktop\.com)$/i, { app: "Telegram", category: "Mensageria", risk: "medium" }],
  [/(?:^|\.)signal\.org$/i, { app: "Signal", category: "Mensageria", risk: "low" }],
  [/(?:^|\.)teams\.(?:microsoft\.com|live\.com)$/i, { app: "Microsoft Teams", category: "Colaboração", risk: "low" }],
  [/(?:^|\.)zoom\.us$/i, { app: "Zoom", category: "Colaboração", risk: "low" }],
  [/(?:^|\.)meet\.google\.com$/i, { app: "Google Meet", category: "Colaboração", risk: "low" }],
  [/(?:^|\.)slack\.com$|(?:^|\.)slack-edge\.com$/i, { app: "Slack", category: "Colaboração", risk: "low" }],
  [/(?:^|\.)(?:discord\.com|discordapp\.com|discord\.gg)$/i, { app: "Discord", category: "Mensageria", risk: "medium" }],
  // Streaming & Redes Sociais
  [/(?:^|\.)(?:youtube\.com|googlevideo\.com|ytimg\.com|youtu\.be)$/i, { app: "YouTube", category: "Streaming", risk: "low" }],
  [/(?:^|\.)(?:netflix\.com|nflxvideo\.net)$/i, { app: "Netflix", category: "Streaming", risk: "low" }],
  [/(?:^|\.)(?:spotify\.com|scdn\.co)$/i, { app: "Spotify", category: "Streaming", risk: "low" }],
  [/(?:^|\.)(?:twitch\.tv|ttvnw\.net)$/i, { app: "Twitch", category: "Streaming", risk: "low" }],
  [/(?:^|\.)(?:tiktok\.com|tiktokcdn\.com|byteoversea\.com)$/i, { app: "TikTok", category: "Redes sociais", risk: "medium" }],
  [/(?:^|\.)(?:instagram\.com|cdninstagram\.com)$/i, { app: "Instagram", category: "Redes sociais", risk: "low" }],
  [/(?:^|\.)(?:facebook\.com|fbcdn\.net)$/i, { app: "Facebook", category: "Redes sociais", risk: "low" }],
  [/(?:^|\.)(?:x\.com|twitter\.com|twimg\.com)$/i, { app: "X / Twitter", category: "Redes sociais", risk: "low" }],
  // Cloud & Produtividade
  [/(?:^|\.)(?:microsoftonline\.com|office\.com|office365\.com|outlook\.com|sharepoint\.com|live\.com)$/i, { app: "Microsoft 365", category: "Produtividade", risk: "low" }],
  [/(?:^|\.)(?:onedrive\.com|1drv\.ms)$/i, { app: "OneDrive", category: "Armazenamento", risk: "low" }],
  [/(?:^|\.)(?:dropbox\.com|dropboxstatic\.com)$/i, { app: "Dropbox", category: "Armazenamento", risk: "medium" }],
  [/(?:^|\.)(?:drive\.google\.com|docs\.google\.com|mail\.google\.com|googleapis\.com|gstatic\.com|google\.com)$/i, { app: "Google Workspace", category: "Produtividade", risk: "low" }],
  [/(?:^|\.)(?:github\.com|githubusercontent\.com)$/i, { app: "GitHub", category: "Desenvolvimento", risk: "low" }],
  [/(?:^|\.)(?:amazonaws\.com|aws\.amazon\.com)$/i, { app: "AWS", category: "Cloud", risk: "low" }],
  [/(?:^|\.)(?:azure\.com|windows\.net)$/i, { app: "Microsoft Azure", category: "Cloud", risk: "low" }],
  [/(?:^|\.)(?:cloudflare\.com|cloudflareinsights\.com)$/i, { app: "Cloudflare", category: "CDN / Infra", risk: "low" }],
  [/(?:^|\.)(?:ubuntu\.com|canonical\.com|debian\.org)$/i, { app: "Atualizações Linux", category: "Sistema", risk: "low" }],
  [/(?:^|\.)(?:windowsupdate\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com)$/i, { app: "Windows Update", category: "Sistema", risk: "low" }],
];

export function extractHost(raw: string): string {
  const s = raw.trim().toLowerCase();
  const m = /^(?:[a-z]+:\/\/)?(\[[^\]]+\]|[^/:?#\s]+)/.exec(s);
  return (m?.[1] ?? s).replace(/\.+$/, "");
}

export function classifyHost(raw: string): AppMatch {
  const host = extractHost(raw);
  for (const [re, match] of RULES) {
    if (re.test(host)) return match;
  }
  return { app: host || "Outros", category: "Web geral", risk: "low" };
}
