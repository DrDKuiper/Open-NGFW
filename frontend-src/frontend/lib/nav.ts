import type { ElementType } from "react";
import { Activity, BarChart3, Bell, Biohazard, Boxes, ClipboardCheck, DatabaseBackup, FileText, Gauge, Globe, LayoutDashboard, Lock, Network, Route, Settings, ShieldAlert, ShieldCheck, Stethoscope, Wifi, Zap } from "lucide-react";

// Navegação única do painel: grupos > itens > abas. O menu lateral mostra os itens; as abas aparecem no topo da seção.
export type NavTab = { title: string; href: string };
export type NavItem = { title: string; icon: ElementType; tabs: NavTab[] };
export type NavGroup = { title: string; items: NavItem[] };

const one = (title: string, icon: ElementType, href: string): NavItem => ({ title, icon, tabs: [{ title, href }] });

export const NAV: NavGroup[] = [
  { title: "Monitor and analyze", items: [
    one("Control center", LayoutDashboard, "/"),
    { title: "Current activity", icon: Activity, tabs: [{ title: "Traffic", href: "/traffic-monitor" }, { title: "Connections", href: "/firewall/states" }, { title: "Flows", href: "/traffic-monitor/flows" }, { title: "What is normal", href: "/traffic-monitor/normal" }, { title: "App-ID (L7)", href: "/traffic-monitor/apps" }] },
    one("Alerts", Bell, "/alerts"),
    one("Configuration health", ClipboardCheck, "/health"),
    one("Reports", BarChart3, "/reports"),
    one("Log viewer", FileText, "/logs"),
    one("Diagnostics", Stethoscope, "/diagnostics"),
  ] },
  { title: "Protect", items: [
    { title: "Rules and policies", icon: ShieldCheck, tabs: [{ title: "Firewall rules", href: "/firewall/rules" }, { title: "NAT rules", href: "/firewall/nat" }, { title: "Country blocking", href: "/firewall/geo" }] },
    { title: "Intrusion prevention", icon: ShieldAlert, tabs: [
      { title: "Overview", href: "/ips" }, { title: "Signatures", href: "/ips/signatures" }, { title: "Threat Prevention", href: "/ips/threat-prevention" },
      { title: "Vulnerability Protection", href: "/ips/vulnerability-protection" }, { title: "Malware Protection", href: "/ips/malware-protection" },
      { title: "Botnet Protection", href: "/ips/botnet-protection" }, { title: "DoS attacks", href: "/dos-protection" }, { title: "IPS Logs", href: "/ips/logs" }, { title: "Settings", href: "/ips/settings" },
    ] },
    { title: "Web", icon: Globe, tabs: [
      { title: "Policy", href: "/web-filter" }, { title: "Categories", href: "/web-filter/categories" }, { title: "Domain lists", href: "/web-filter/profiles" },
      { title: "Safe Search", href: "/web-filter/safe-search" }, { title: "Anti-DoH / QUIC", href: "/web-filter/antidoh" }, { title: "Proxy", href: "/proxy" },
    ] },
    { title: "Antivirus", icon: Biohazard, tabs: [
      { title: "Overview", href: "/antivirus" }, { title: "Scan settings", href: "/antivirus/profiles" }, { title: "Detections", href: "/antivirus/quarantine" },
      { title: "Signatures", href: "/antivirus/signatures" }, { title: "Logs", href: "/antivirus/logs" },
    ] },
    { title: "Threat response", icon: Zap, tabs: [{ title: "Overview", href: "/threats" }, { title: "Behavior (NDR)", href: "/threats/ndr" }, { title: "Quarantine", href: "/threats/quarantine" }, { title: "CrowdSec", href: "/threats/crowdsec" }] },
  ] },
  { title: "Configure", items: [
    { title: "Network", icon: Network, tabs: [
      { title: "Interfaces", href: "/network/interfaces" }, { title: "Zones", href: "/firewall/zones" }, 
      { title: "DNS", href: "/network/dns" }, { title: "DHCP", href: "/network/dhcp" }, { title: "VLAN", href: "/network/vlan" },
      { title: "Neighbors (ARP/NDP)", href: "/network/neighbors" }, { title: "Discovery & enrichment", href: "/network/enrichment" },
    ] },
    { title: "Routing", icon: Route, tabs: [{ title: "Static Routes", href: "/network/static-routes" }, { title: "Gateways and failover", href: "/network/routing-objects" }] },
    one("VPN", Lock, "/vpn"),
    one("Traffic Shaping", Gauge, "/traffic-shaping"),
    { title: "Hosts and services", icon: Boxes, tabs: [{ title: "Addresses", href: "/firewall/address-objects" }, { title: "Services", href: "/firewall/service-objects" }, { title: "Lists", href: "/firewall/lists" }] },
  ] },
  { title: "System", items: [
    { title: "Administration", icon: Settings, tabs: [{ title: "System", href: "/system/configuration" }, { title: "Panel access", href: "/user-management" }] },
    { title: "Backup & versions", icon: DatabaseBackup, tabs: [{ title: "Backup / Restore", href: "/system/backup" }, { title: "Versions", href: "/system/firmware" }] },
    { title: "SIEM & Alerts", icon: Wifi, tabs: [{ title: "Syslog (SIEM)", href: "/siem-integration" }, { title: "Notifications (Webhooks)", href: "/siem-integration/webhooks" }] },
  ] },
];

// Aba da rota atual: igualdade exata ou, para páginas de detalhe (/network/interfaces/enX0), a aba mais específica.
export function locate(pathname: string): { group: NavGroup; item: NavItem; tab: NavTab } | null {
  const path = pathname.replace(/\/+$/, "") || "/";
  let best: { group: NavGroup; item: NavItem; tab: NavTab } | null = null;
  for (const group of NAV) for (const item of group.items) for (const tab of item.tabs) {
    if (tab.href === path) return { group, item, tab };
    if (tab.href !== "/" && path.startsWith(tab.href + "/") && (!best || tab.href.length > best.tab.href.length)) best = { group, item, tab };
  }
  return best;
}
