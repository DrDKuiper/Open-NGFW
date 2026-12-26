#!/usr/bin/env python3
"""DNS para a rede (dnsnet-apply): o Unbound passa a atender a LAN e a VPN, com o filtro web, e as consultas a DNS externos
que atravessam o gateway são desviadas para ele. O domínio interno continua respondido pelos servidores da rede (AD)."""
import ipaddress, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import STATE, die, run, ufw, write

CONF = "/etc/unbound/unbound.conf.d/gk-ngfw-lan.conf"
NAT = f"{STATE}/nft.d/dns.nft"
PRIV = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"


def main():
    cfg = gklib.settings("dns")
    vpn = gklib.settings("vpn")
    if not isinstance(cfg, dict):
        die("Configuração de DNS inválida.")
    if not isinstance(vpn, dict):
        vpn = {}
    lan, ip = gklib.mgmt()
    old = open(CONF).read() if os.path.exists(CONF) else None
    nets = [str(i.network) for d, i in gklib.connected() if d == lan]
    ifs = [lan]
    for k, dev, dflt in (("wireguard", "gk-wg0", "10.66.0.0/24"), ("openvpn", "gk-ovpn0", "10.67.0.0/24")):
        if (vpn.get(k) or {}).get("enabled"):
            nets.append(str(ipaddress.IPv4Network(str(vpn[k].get("network", dflt)), strict=False)))
            ifs.append(dev)
    if cfg.get("serve"):
        text = f"# Gerado por gk-ngfw-fix dnsnet-apply. Não edite: é sobrescrito.\nserver:\n  interface: 127.0.0.1\n  interface: ::1\n  interface: {ip}\n  ip-freebind: yes\n  prefetch: yes\n  msg-cache-size: 64m\n  rrset-cache-size: 128m\n"
        text += "".join(f"  access-control: {n} allow\n" for n in nets)
        dom = str(cfg.get("internal_domain") or "").strip().strip(".").lower()
        servers = []
        for s in cfg.get("internal_servers", []):
            try:
                servers.append(str(ipaddress.ip_address(gklib.plain(s))))
            except ValueError:
                die(f"Servidor DNS interno inválido: {s}")
        if ip in servers:
            die("O servidor DNS interno não pode ser o próprio gateway.")
        if dom:
            if not re.match(r"^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}\Z", dom):
                die("Domínio interno inválido.")
            if not servers:
                die("Informe ao menos um servidor DNS para o domínio interno.")
            zones = [dom, "10.in-addr.arpa", "168.192.in-addr.arpa"] + [f"{i}.172.in-addr.arpa" for i in range(16, 32)]
            text += f'  private-domain: "{dom}"\n' + "".join(f'  domain-insecure: "{z}"\n' for z in zones) + "".join(f'  local-zone: "{z}." nodefault\n' for z in zones[1:])
            text += "".join(f'forward-zone:\n  name: "{z}"\n' + "".join(f"  forward-addr: {s}\n" for s in servers) for z in zones)
        write(CONF, text, 0o644)
    elif old is not None:
        os.remove(CONF)
    new = open(CONF).read() if os.path.exists(CONF) else None
    if new != old:
        ok = run("unbound-checkconf")[0] == 0 and run("systemctl", "restart", "unbound", timeout=120)[0] == 0
        if not ok:
            err = run("unbound-checkconf")[2]
            os.remove(CONF) if old is None else write(CONF, old, 0o644)
            run("systemctl", "restart", "unbound", timeout=120)
            die("O Unbound recusou a configuração; a anterior foi mantida. " + err.strip()[-160:])
    text = "table ip gk_dns\ndelete table ip gk_dns\n"
    fwd = []
    if cfg.get("serve") and cfg.get("redirect"):
        names = "{ " + ", ".join(f'"{i}"' for i in ifs) + " }"
        text += f"table ip gk_dns {{\n    chain pre {{\n        type nat hook prerouting priority -110; policy accept;\n        iifname {names} meta l4proto {{ tcp, udp }} th dport 53 ip daddr != {PRIV} counter dnat to {ip}:53\n    }}\n}}\n"
        fwd = [f"iifname {names} meta l4proto {{ tcp, udp }} th dport 853 counter reject"]      # DNS cifrado por fora
    rc, _, err = run("nft", "-f", "-", stdin=text)
    if rc:
        die("Desvio de DNS recusado: " + err[:150])
    write(NAT, text)
    inp = [f'iifname "{i}" meta l4proto {{ tcp, udp }} th dport 53 counter accept' for i in ifs] if cfg.get("serve") else []
    gklib.ext_set("dns", inp, fwd)
    ufw_state = f"{STATE}/dns-ufw.json"
    old_nets = json.load(open(ufw_state)) if os.path.exists(ufw_state) else []
    new_nets = nets if cfg.get("serve") else []
    for n in old_nets:
        if n not in new_nets:
            ufw(["53/udp", "53/tcp"], False, src=n)
    for n in new_nets:
        if n not in old_nets:
            ufw(["53/udp", "53/tcp"], True, src=n, note="DNS GateKeeper")
    write(ufw_state, json.dumps(new_nets))
    print(("DNS atendendo a rede em " + ip + (", com desvio dos DNS externos." if fwd else ".")) if cfg.get("serve") else "DNS atende só o próprio gateway.")


main()
