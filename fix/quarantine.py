#!/usr/bin/env python3
"""Quarentena ativa de hosts (quarantine-apply / status).

Isola hosts comprometidos (IPv4 /32 ou MAC) em tabela nftables própria (inet gk_quarantine,
prioridade -145 antes das regras do painel), cortando conexões já abertas imediatamente.
Travas obrigatórias: nunca isola o próprio gateway, loopback, broadcast, multicast, CIDR
ou hosts presentes na lista "protected". Destinos em "remediation" continuam acessíveis
para permitir suporte remoto / EDR / Active Directory.
"""
import ipaddress, json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import EXT, STATE, die, run, write

FILE = f"{EXT}/quarantine.nft"
PUBLIC = f"{STATE}/quarantine.json"
EMPTY = "table inet gk_quarantine\ndelete table inet gk_quarantine\n"
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z")


def self_identities():
    ips = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
    macs = set()
    try:
        for _, iface in gklib.connected():
            ips.add(str(iface.ip))
    except Exception:
        pass
    try:
        _, mgmt_ip = gklib.mgmt()
        ips.add(mgmt_ip)
    except SystemExit:
        pass
    if os.path.isdir("/sys/class/net"):
        for name in os.listdir("/sys/class/net"):
            try:
                m = open(f"/sys/class/net/{name}/address").read().strip().lower()
                if MAC_RE.match(m) and m != "00:00:00:00:00:00":
                    macs.add(m)
            except OSError:
                pass
    return ips, macs


def parse_protected(items):
    nets, macs = [], set()
    for raw in items or []:
        s = str(raw).strip().lower()
        if not s:
            continue
        if MAC_RE.match(s):
            macs.add(s)
            continue
        try:
            n = ipaddress.ip_network(s, strict=False)
            if n.version == 4 and n.prefixlen >= 8:
                nets.append(n)
        except ValueError:
            continue
    return nets, macs


def parse_remediation(items):
    out = []
    for raw in items or []:
        s = str(raw).strip()
        if not s:
            continue
        port = None
        if ":" in s and not s.count(":") > 1:
            addr_part, port_part = s.rsplit(":", 1)
            if port_part.isascii() and port_part.isdigit() and 1 <= int(port_part) <= 65535:
                s, port = addr_part.strip(), int(port_part)
            else:
                continue
        try:
            n = ipaddress.ip_network(s, strict=False)
            if n.version == 4 and n.prefixlen >= 8:
                out.append((str(n), port))
        except ValueError:
            continue
    return out


def is_protected(target, kind, self_ips, self_macs, prot_nets, prot_macs):
    if kind == "mac":
        return target in self_macs or target in prot_macs
    try:
        ip = ipaddress.IPv4Address(target)
    except ValueError:
        return True
    if target in self_ips or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return True
    return any(ip in n for n in prot_nets)


def current_dropped():
    rc, txt, _ = run("nft", "-j", "list", "counter", "inet", "gk_quarantine", "q_drop")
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


def normalize_hosts(cfg, now=None):
    now = int(time.time() if now is None else now)
    self_ips, self_macs = self_identities()
    prot_nets, prot_macs = parse_protected(cfg.get("protected"))
    active, skipped = [], []
    seen = set()
    for item in cfg.get("hosts") or []:
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") or "").strip().lower()
        kind = str(item.get("kind") or "").strip().lower()
        if not kind:
            kind = "mac" if MAC_RE.match(target) else "ip"
        if kind not in ("ip", "mac"):
            continue
        if kind == "mac":
            if not MAC_RE.match(target):
                skipped.append(f"{target}: MAC inválido")
                continue
        else:
            if "/" in target:
                skipped.append(f"{target}: informe apenas host IPv4 único (sem CIDR)")
                continue
            try:
                ip = ipaddress.IPv4Address(target)
                target = str(ip)
            except ValueError:
                skipped.append(f"{target}: IPv4 inválido")
                continue
        exp = item.get("expires_at")
        if exp is not None:
            try:
                exp = int(exp)
            except (TypeError, ValueError):
                exp = None
            if exp is not None and exp <= now:
                continue
        if is_protected(target, kind, self_ips, self_macs, prot_nets, prot_macs):
            skipped.append(f"{target}: protegido ou do próprio gateway")
            continue
        if (kind, target) in seen:
            continue
        seen.add((kind, target))
        active.append({
            "target": target,
            "kind": kind,
            "reason": str(item.get("reason") or "Isolado pelo operador")[:200],
            "added_at": int(item.get("added_at") or now),
            "expires_at": exp,
            "by": str(item.get("by") or "admin")[:64],
        })
    return active, skipped


def build_ruleset(active, remediation, dropped=(0, 0), now=None):
    if not active:
        return EMPTY
    now = int(time.time() if now is None else now)
    ip_elems, mac_elems = [], []
    for h in active:
        rem = ""
        if h["expires_at"] is not None:
            ttl = max(1, h["expires_at"] - now)
            rem = f" timeout {ttl}s"
        if h["kind"] == "ip":
            ip_elems.append(f"{h['target']}{rem}")
        else:
            mac_elems.append(f"{h['target']}{rem}")

    rem_rules = []
    for net, port in remediation:
        if port is not None:
            rem_rules.append(f"        ip daddr {net} meta l4proto {{ tcp, udp }} th dport {port} accept")
        else:
            rem_rules.append(f"        ip daddr {net} accept")

    lines = [
        EMPTY.rstrip(),
        "table inet gk_quarantine {",
        f"    counter q_drop {{ packets {int(dropped[0])} bytes {int(dropped[1])} }}",
        "    set ips {",
        "        type ipv4_addr",
        "        flags timeout",
    ]
    if ip_elems:
        lines.append(f"        elements = {{ {', '.join(ip_elems)} }}")
    lines += [
        "    }",
        "    set macs {",
        "        type ether_addr",
        "        flags timeout",
    ]
    if mac_elems:
        lines.append(f"        elements = {{ {', '.join(mac_elems)} }}")
    lines += [
        "    }",
        "    chain barra {",
        '        limit rate 50/second burst 100 packets log prefix "gk:D:quarantine " group 5',
        '        counter name "q_drop" drop',
        "    }",
        "    chain forward {",
        "        type filter hook forward priority -145; policy accept;",
        *rem_rules,
    ]
    if ip_elems:
        lines.append("        ip saddr @ips goto barra")
        lines.append("        ip daddr @ips goto barra")
    if mac_elems:
        lines.append("        ether saddr @macs goto barra")
    lines += [
        "    }",
        "    chain input {",
        "        type filter hook input priority -145; policy accept;",
        *rem_rules,
    ]
    if ip_elems:
        lines.append("        ip saddr @ips goto barra")
    if mac_elems:
        lines.append("        ether saddr @macs goto barra")
    lines += [
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def publish(enabled, active, dropped, skipped=()):
    info = {
        "enabled": bool(enabled),
        "active_count": len(active),
        "hosts": active,
        "dropped": [int(dropped[0]), int(dropped[1])],
        "skipped": list(skipped)[:20],
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    write(PUBLIC, json.dumps(info), 0o640, "ngfw")
    return info


def apply():
    cfg = gklib.settings("quarantine")
    if not isinstance(cfg, dict):
        die("Configuração de quarentena inválida.")
    enabled = cfg.get("enabled", True) is not False
    remediation = parse_remediation(cfg.get("remediation"))
    active, skipped = normalize_hosts(cfg) if enabled else ([], [])
    dropped = current_dropped()
    text = build_ruleset(active, remediation, dropped)
    rc, _, err = run("nft", "-c", "-f", "-", stdin=text)
    if rc:
        die("O nftables recusou a quarentena: " + err.strip()[:160])
    rc, _, err = run("nft", "-f", "-", stdin=text)
    if rc:
        die("Falha ao aplicar a quarentena: " + err.strip()[:160])
    if active:
        write(FILE, text, 0o600)
    elif os.path.exists(FILE):
        os.remove(FILE)
    publish(enabled, active, dropped, skipped)
    if not enabled:
        print("Quarentena desligada: nenhum host está isolado.")
    elif not active:
        print("Quarentena ativa: 0 hosts isolados." + (f" ({len(skipped)} ignorado(s))" if skipped else ""))
    else:
        print(f"Quarentena aplicada: {len(active)} host(s) isolado(s)." + (f" ({len(skipped)} ignorado(s))" if skipped else ""))


def status():
    cfg = gklib.settings("quarantine")
    if not isinstance(cfg, dict):
        return
    enabled = cfg.get("enabled", True) is not False
    active, skipped = normalize_hosts(cfg) if enabled else ([], [])
    dropped = current_dropped()
    publish(enabled, active, dropped, skipped)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "apply"
    if cmd == "status":
        status()
    else:
        apply()
