#!/usr/bin/env python3
"""Bloqueio de DNS-over-HTTPS (DoH), DNS-over-TLS (DoT) e QUIC (antidoh-apply).

Tabela própria inet gk_antidoh (prioridade -140), persistida em nft.d/antidoh.nft.
Começa desligado por padrão até ativação no painel (/web-filter/antidoh).
"""
import ipaddress, json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import EXT, STATE, die, run, write

FILE = f"{EXT}/antidoh.nft"
PUBLIC = f"{STATE}/antidoh.json"
EMPTY = "table inet gk_antidoh\ndelete table inet gk_antidoh\n"

# Servidores DoH públicos conhecidos (Cloudflare, Google, Quad9, AdGuard, OpenDNS, CleanBrowsing, Mullvad, ControlD, NextDNS)
DEFAULT_DOH_V4 = [
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
    "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "94.140.14.15", "94.140.15.16",
    "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
    "185.228.168.168", "185.228.169.168", "185.228.168.9", "185.228.169.9",
    "45.90.28.0/24", "45.90.30.0/24",
    "194.242.2.2", "194.242.2.3", "194.242.2.4",
    "76.76.2.0", "76.76.10.0", "76.76.2.2", "76.76.10.2",
]
DEFAULT_DOH_V6 = [
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112", "2606:4700:4700::1113",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:fe::9", "2620:fe::10", "2620:fe::11",
    "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
    "2620:119:35::35", "2620:119:53::53",
    "2a07:a8c0::/48", "2a07:a8c1::/48",
    "2a0d:2a00:1::", "2a0d:2a00:2::",
]


def parse_nets(items):
    v4, v6 = [], []
    for raw in items or []:
        s = str(raw).strip()
        if not s:
            continue
        try:
            n = ipaddress.ip_network(gklib.plain(s), strict=False)
        except ValueError:
            continue
        if n.version == 4 and n.prefixlen >= 8:
            v4.append(n)
        elif n.version == 6 and n.prefixlen >= 24:
            v6.append(n)
    return list(ipaddress.collapse_addresses(v4)), list(ipaddress.collapse_addresses(v6))


def wan_ifaces():
    try:
        from firewall import zone_map
        return zone_map(gklib.api("/network/interfaces")).get("WAN", [])
    except Exception:
        return []


def current_dropped():
    rc, txt, _ = run("nft", "-j", "list", "counter", "inet", "gk_antidoh", "doh_drop")
    if rc != 0 or not txt:
        return [0, 0]
    try:
        for obj in json.loads(txt).get("nftables", []):
            if "counter" in obj:
                c = obj["counter"]
                return [int(c.get("packets", 0)), int(c.get("bytes", 0))]
    except (ValueError, KeyError, TypeError):
        pass
    return [0, 0]


def build_ruleset(cfg, wan=None, dropped=(0, 0)):
    if not cfg.get("enabled"):
        return EMPTY, {"enabled": False, "block_doh": False, "block_dot": False, "block_quic": False, "doh_v4": 0, "doh_v6": 0}
    block_doh = cfg.get("block_doh") is not False
    block_dot = cfg.get("block_dot") is not False
    block_quic = cfg.get("block_quic") is True
    if not (block_doh or block_dot or block_quic):
        return EMPTY, {"enabled": True, "block_doh": False, "block_dot": False, "block_quic": False, "doh_v4": 0, "doh_v6": 0}

    ev4, ev6 = parse_nets(cfg.get("extra_ips"))
    xv4, xv6 = parse_nets(cfg.get("except_ips"))
    dv4, dv6 = parse_nets(DEFAULT_DOH_V4 + [str(n) for n in ev4] + DEFAULT_DOH_V6 + [str(n) for n in ev6])

    oif = ("oifname { " + ", ".join(json.dumps(i) for i in wan) + " } ") if wan else ""
    lines = [
        EMPTY.rstrip(),
        "table inet gk_antidoh {",
        f"    counter doh_drop {{ packets {int(dropped[0])} bytes {int(dropped[1])} }}",
    ]
    if dv4:
        lines += ["    set doh4 {", "        type ipv4_addr", "        flags interval", f"        elements = {{ {', '.join(map(str, dv4))} }}", "    }"]
    if dv6:
        lines += ["    set doh6 {", "        type ipv6_addr", "        flags interval", f"        elements = {{ {', '.join(map(str, dv6))} }}", "    }"]
    lines += [
        "    chain barra {",
        '        limit rate 50/second burst 100 packets log prefix "gk:D:doh " group 5',
        '        counter name "doh_drop" reject',
        "    }",
        "    chain forward {",
        "        type filter hook forward priority -140; policy accept;",
    ]
    if xv4:
        lines.append(f"        ip saddr {{ {', '.join(map(str, xv4))} }} accept")
    if xv6:
        lines.append(f"        ip6 saddr {{ {', '.join(map(str, xv6))} }} accept")
    if block_dot:
        lines.append(f"        {oif}meta l4proto {{ tcp, udp }} th dport 853 goto barra")
    if block_quic:
        lines.append(f"        {oif}udp dport 443 goto barra")
    if block_doh:
        if dv4:
            lines.append(f"        {oif}ip daddr @doh4 meta l4proto {{ tcp, udp }} th dport 443 goto barra")
        if dv6:
            lines.append(f"        {oif}ip6 daddr @doh6 meta l4proto {{ tcp, udp }} th dport 443 goto barra")
    lines += ["    }", "}", ""]
    return "\n".join(lines), {
        "enabled": True,
        "block_doh": block_doh,
        "block_dot": block_dot,
        "block_quic": block_quic,
        "doh_v4": len(dv4),
        "doh_v6": len(dv6),
    }


def apply():
    cfg = gklib.settings("antidoh")
    if not isinstance(cfg, dict):
        die("Configuração Anti-DoH inválida.")
    wan = wan_ifaces()
    dropped = current_dropped()
    text, info = build_ruleset(cfg, wan, dropped)
    rc, _, err = run("nft", "-c", "-f", "-", stdin=text)
    if rc:
        die("O nftables recusou Anti-DoH/QUIC: " + err.strip()[:160])
    rc, _, err = run("nft", "-f", "-", stdin=text)
    if rc:
        die("Falha ao aplicar Anti-DoH/QUIC: " + err.strip()[:160])
    if info["enabled"] and (info["block_doh"] or info["block_dot"] or info["block_quic"]):
        write(FILE, text, 0o600)
    elif os.path.exists(FILE):
        os.remove(FILE)
    info["dropped"] = [int(dropped[0]), int(dropped[1])]
    info["ifaces"] = wan
    info["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write(PUBLIC, json.dumps(info), 0o640, "ngfw")
    if not info["enabled"]:
        print("Anti-DoH/QUIC desligado.")
    else:
        parts = [p for p, on in (("DoH", info["block_doh"]), ("DoT 853", info["block_dot"]), ("QUIC UDP/443", info["block_quic"])) if on]
        print(f"Anti-DoH ativo: {', '.join(parts) or 'nenhum'} ({info['doh_v4']} IPv4, {info['doh_v6']} IPv6).")


if __name__ == "__main__":
    apply()
