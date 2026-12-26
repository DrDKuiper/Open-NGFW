// Tipos do visualizador de logs, usados pelo servidor e pelo navegador.
export type Mod = "firewall" | "web" | "ips" | "threats" | "auth" | "admin";
export type Sub = "allowed" | "denied" | "alert" | "info" | "ended";
export type Ev = {
  id: string; t: number; mod: Mod; sub: Sub; src?: string; dst?: string; sport?: number; dport?: number; proto?: string; in?: string; out?: string;
  rule?: string; text?: string; user?: string; bytes?: number; severity?: string; via?: string;
};
// filtro que o banco sabe aplicar; "sub" aceita vários valores separados por vírgula
export type Filt = { col: string; op: "is" | "not"; value: string };
export const MODS: { id: Mod | "all"; title: string }[] = [
  { id: "all", title: "All" }, { id: "firewall", title: "Firewall" }, { id: "web", title: "Web" }, { id: "ips", title: "IPS" },
  { id: "threats", title: "Threats and DoS" }, { id: "auth", title: "Authentication" }, { id: "admin", title: "Administration" },
];
