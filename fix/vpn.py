#!/usr/bin/env python3
"""Aplica a VPN cadastrada no painel (settings/vpn.json): WireGuard, SSL (OpenVPN) e Tailscale.

Chaves privadas do servidor nascem aqui e não saem do root. A do cliente WireGuard é gerada pelo painel e mostrada uma vez
(aqui só chega a pública). O perfil OpenVPN de cada usuário fica em vpn-out/, legível pelo painel para baixar.
"""
import base64, ipaddress, json, os, re, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import STATE, die, run, ufw, write

DIR, OUT = "/etc/gk-ngfw/vpn", f"{STATE}/vpn-out"
WG, OV = "gk-wg0", "gk-ovpn0"
NAT = f"{STATE}/nft.d/vpn.nft"
LOG = 'log prefix "gk:A:vpn " group 5 counter accept'
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}\Z")
HOST = re.compile(r"^(?=.{1,253}\Z)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def key(v, what):
    try:
        ok = len(base64.b64decode(str(v), validate=True)) == 32
    except Exception:
        ok = False
    return str(v) if ok else die(f"{what}: chave inválida.")


def port(v):
    p = int(v)
    if not 1 <= p <= 65535 or p in (22, 53, 3000, 3128, 8091):
        die(f"Porta {v} não pode ser usada pela VPN.")
    return p


def net(v, taken, what):
    try:
        n = ipaddress.ip_network(str(v), strict=False)
    except ValueError:
        die(f"{what}: rede {v} inválida.")
    if n.version != 4 or n.prefixlen < 8:
        die(f"{what}: rede {n} inválida.")
    for name, o in taken:
        if n.overlaps(o):
            die(f"{what}: a rede {n} se sobrepõe a {o} ({name}).")
    taken.append((what, n))
    return n


def host(v):
    v = str(v or "").strip()
    if v and not HOST.match(v):
        die("Endereço público da VPN inválido.")
    return v


def rules(cfg, dev, lan, wan, sites=()):
    fwd = []
    if cfg.get("allow_lan", True):
        fwd.append(f'iifname "{dev}" oifname "{lan}" {LOG}')
    if cfg.get("allow_internet") and wan and wan != lan:
        fwd.append(f'iifname "{dev}" oifname "{wan}" {LOG}')
    if sites:
        fwd.append(f'iifname "{lan}" oifname "{dev}" ip daddr {{ {", ".join(sites)} }} {LOG}')
    return fwd


def wireguard(cfg, taken, lan, wan):
    unit = f"wg-quick@{WG}"
    conf = f"/etc/wireguard/{WG}.conf"
    k = f"{DIR}/wg.key"
    if not os.path.exists(k):
        rc_k, gen, err_k = run("wg", "genkey")
        if rc_k or not gen.strip():
            die("Falha ao gerar chave WireGuard: " + (err_k or "").strip()[:120])
        write(k, gen)
    pub = run("wg", "pubkey", stdin=open(k).read())[1].strip()
    if not cfg.get("enabled"):
        run("systemctl", "disable", "--now", unit)
        return pub, [], [], None, None
    p, n = port(cfg.get("port", 51820)), net(cfg.get("network", "10.66.0.0/24"), taken, "WireGuard")
    me = next(n.hosts())
    text = f"# Gerado por gk-ngfw-fix vpn-apply. Não edite: é sobrescrito.\n[Interface]\nAddress = {me}/{n.prefixlen}\nListenPort = {p}\nPrivateKey = {open(k).read().strip()}\nMTU = 1420\n"
    used, sites = {me}, []
    for peer in cfg.get("peers", []):
        name = str(peer.get("name", "")).strip()
        if not NAME.match(name):
            die(f"WireGuard: nome {name[:40]!r} inválido.")
        if not peer.get("enabled", True):
            continue
        try:
            ip = ipaddress.ip_address(str(peer.get("ip")))
        except ValueError:
            die(f"{name}: IP inválido.")
        if ip not in n or ip in used:
            die(f"{name}: o IP {ip} está fora de {n} ou repetido.")
        used.add(ip)
        allowed = [f"{ip}/32"]
        if peer.get("type") == "site":
            mine = [str(net(x, taken, f"site {name}")) for x in peer.get("networks", [])]
            if not mine:
                die(f"{name}: informe as redes do outro lado.")
            allowed += mine
            sites += mine
        text += f"\n# {name}\n[Peer]\nPublicKey = {key(peer.get('pubkey'), name)}\nAllowedIPs = {', '.join(allowed)}\n"
        if peer.get("psk"):
            text += f"PresharedKey = {key(peer['psk'], name)}\n"
        if peer.get("endpoint"):
            h, _, pt = str(peer["endpoint"]).strip().rpartition(":")
            if not HOST.match(h) or not (pt.isascii() and pt.isdigit() and 1 <= int(pt) <= 65535):
                die(f"{name}: endereço do outro lado inválido (use host:porta).")
            text += f"Endpoint = {h}:{int(pt)}\nPersistentKeepalive = 25\n"
    old = open(conf).read() if os.path.exists(conf) else ""
    write(conf, text)
    head = lambda t: t.split("\n[Peer]")[0].split("\n#")[0]
    active = run("systemctl", "is-active", unit)[1].strip() == "active"
    had_site_routes = any(not l.strip().endswith("/32") for l in old.splitlines() if l.startswith("AllowedIPs ="))
    if active and head(old) == head(text) and not sites and not had_site_routes and "Keepalive" not in old:
        rc, stripped, err = run("wg-quick", "strip", WG)        # só os clientes mudaram: quem está conectado não cai
        rc = rc or run("wg", "syncconf", WG, "/dev/stdin", stdin=stripped)[0]
    else:
        rc = run("systemctl", "restart", unit)[0]
    if rc:
        write(conf, old) if old else os.remove(conf)
        run("systemctl", "restart" if old else "stop", unit)
        die("O WireGuard não subiu; a configuração anterior foi mantida.")
    run("systemctl", "enable", unit)
    return pub, [f"udp dport {p} {LOG}", f'iifname "{WG}" icmp type echo-request accept'], rules(cfg, WG, lan, wan, sites), n, f"{p}/udp"


def ossl(*a, **k):
    rc, out, err = run("openssl", *a, **k)
    if rc:
        die("Falha ao gerar certificado: " + err[-150:])
    return out


def cert(name, ext, days):
    b = f"{DIR}/pki/{name}"
    ossl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", b + ".key", "-out", b + ".csr", "-subj", f"/CN={name}")
    write(b + ".ext", f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={ext}\n")
    ossl("x509", "-req", "-in", b + ".csr", "-CA", f"{DIR}/pki/ca.crt", "-CAkey", f"{DIR}/pki/ca.key", "-set_serial", "0x" + os.urandom(16).hex(), "-days", str(days), "-sha256", "-extfile", b + ".ext", "-out", b + ".crt")
    os.remove(b + ".csr")
    os.remove(b + ".ext")


def openvpn(cfg, taken, lan, wan, lan_nets, dns):
    unit, conf, pki = "openvpn-server@gk", "/etc/openvpn/server/gk.conf", f"{DIR}/pki"
    if not cfg.get("enabled"):
        run("systemctl", "disable", "--now", unit)
        return [], [], None, None
    p, proto = port(cfg.get("port", 1194)), cfg.get("proto") if cfg.get("proto") in ("udp", "tcp") else "udp"
    n, ep = net(cfg.get("network", "10.67.0.0/24"), taken, "VPN SSL"), host(cfg.get("endpoint"))
    if p == 443 and (proto != "tcp" or not wan or wan == lan):
        die("A porta 443 só pode ser usada em TCP e na interface WAN: na LAN ela é do painel.")
    os.makedirs(pki, mode=0o700, exist_ok=True)
    os.makedirs(OUT, mode=0o750, exist_ok=True)
    shutil.chown(OUT, "root", "ngfw")
    if not os.path.exists(f"{pki}/ca.crt"):
        ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650", "-keyout", f"{pki}/ca.key", "-out", f"{pki}/ca.crt", "-subj", "/CN=GateKeeper VPN CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        run("openvpn", "--genkey", "tls-crypt", f"{pki}/tc.key")
    if not os.path.exists(f"{pki}/server.crt"):
        cert("server", "serverAuth", 3650)
    users = {}
    for u in cfg.get("users", []):
        name = str(u.get("name", "")).strip()
        if not NAME.match(name) or name in ("server", "ca", "tc") or name in users:
            die(f"Usuário de VPN {name[:40]!r} inválido ou repetido.")
        users[name] = u.get("enabled", True)
    # lista branca no servidor: apagar ou desativar o usuário corta o acesso mesmo com o certificado válido
    ccd = "/etc/openvpn/server/gk-ccd"
    was = set(os.listdir(ccd)) if os.path.isdir(ccd) else set()
    kick = bool(was - {n for n, on in users.items() if on})   # alguém perdeu o acesso: derruba as sessões abertas
    shutil.rmtree(ccd, ignore_errors=True)
    os.makedirs(ccd, mode=0o755)
    os.chmod(ccd, 0o755)                                    # lida depois de o servidor virar "nobody"
    for name, on in users.items():
        if not os.path.exists(f"{pki}/{name}.crt"):
            cert(name, "clientAuth", 1095)
        if on:
            write(f"{ccd}/{name}", "", 0o644)
        full = cfg.get("allow_internet")
        ovpn = f"client\ndev tun\nproto {proto}\nremote {ep or 'INFORME-O-ENDERECO'} {p}\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\nverify-x509-name server name\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\nauth-nocache\nverb 3\n"
        ovpn += "".join(f"<{t}>\n{open(f).read().strip()}\n</{t}>\n" for t, f in (("ca", f"{pki}/ca.crt"), ("cert", f"{pki}/{name}.crt"), ("key", f"{pki}/{name}.key"), ("tls-crypt", f"{pki}/tc.key")))
        write(f"{OUT}/{name}.ovpn", ovpn, 0o640, "ngfw")
    for f in os.listdir(pki):
        b = f.rsplit(".", 1)[0]
        if b not in users and b not in ("ca", "tc", "server"):
            os.remove(f"{pki}/{f}")
    for f in os.listdir(OUT):
        if f.endswith(".ovpn") and f[:-5] not in users:
            os.remove(f"{OUT}/{f}")
    push = "".join(f'push "route {x.network_address} {x.netmask}"\n' for x in lan_nets) if cfg.get("allow_lan", True) else ""
    if cfg.get("allow_internet"):
        push += 'push "redirect-gateway def1"\n'
    push += "".join(f'push "dhcp-option DNS {d}"\n' for d in dns)
    local = next((str(i.ip) for d, i in gklib.connected() if d == wan), None) if p == 443 else None
    if p == 443 and not local:
        die("A interface WAN não possui endereço IPv4 para escutar na porta 443.")
    text = f"# Gerado por gk-ngfw-fix vpn-apply. Não edite: é sobrescrito.\nport {p}\nproto {proto}\n" + (f"local {local}\n" if local else "") + f"dev {OV}\ndev-type tun\ntopology subnet\nserver {n.network_address} {n.netmask}\nca {pki}/ca.crt\ncert {pki}/server.crt\nkey {pki}/server.key\ntls-crypt {pki}/tc.key\ndh none\ntls-version-min 1.2\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\nremote-cert-tls client\nclient-config-dir {ccd}\nccd-exclusive\nkeepalive 10 60\npersist-key\npersist-tun\nuser nobody\ngroup nogroup\nstatus /run/openvpn-server/status-gk.log 10\nstatus-version 2\nverb 3\n{push}" + ("explicit-exit-notify 1\n" if proto == "udp" else "")
    old = open(conf).read() if os.path.exists(conf) else ""
    write(conf, text)
    if old != text or run("systemctl", "is-active", unit)[1].strip() != "active" or kick:
        if run("systemctl", "restart", unit)[0] or (time.sleep(3) or run("systemctl", "is-active", unit)[1].strip() != "active"):
            log = run("journalctl", "-u", unit, "-n", "6", "--no-pager", "-o", "cat")[1]
            write(conf, old) if old else os.remove(conf)
            run("systemctl", "restart" if old else "stop", unit)
            print(log)
            die("A VPN SSL não subiu; a configuração anterior foi mantida.")
    run("systemctl", "enable", unit)
    # quem foi desativado cai na hora; TCP/443 fica estritamente restrito ao IP da WAN para não expor o painel
    in_rule = f'iifname "{wan}" ip daddr {local} tcp dport 443 {LOG}' if p == 443 else f"{proto} dport {p} {LOG}"
    port_spec = {"port": f"{p}/{proto}", "dst": local} if p == 443 else f"{p}/{proto}"
    return [in_rule, f'iifname "{OV}" icmp type echo-request accept'], rules(cfg, OV, lan, wan), n, port_spec


def tailscale(cfg, lan, wan):
    have = shutil.which("tailscale")
    if not cfg.get("enabled"):
        if have:
            run("tailscale", "down")
            run("systemctl", "disable", "--now", "tailscaled")
        return [], [], None
    if not have:
        code = re.search(r"^VERSION_CODENAME=(\w+)", open("/etc/os-release").read(), re.M).group(1)
        base = "https://pkgs.tailscale.com/stable/ubuntu/" + code
        for url, dst in ((base + ".noarmor.gpg", "/usr/share/keyrings/tailscale-archive-keyring.gpg"), (base + ".tailscale-keyring.list", "/etc/apt/sources.list.d/tailscale.list")):
            if run("curl", "-fsS", "--max-time", "60", "-o", dst, url)[0]:
                die("Não consegui baixar o repositório do Tailscale.")
        run("apt-get", "update", "-qq", "-o", "Dir::Etc::sourcelist=sources.list.d/tailscale.list", "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0", timeout=180)
        if run("env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-qq", "tailscale", timeout=300)[0]:
            die("A instalação do Tailscale falhou.")
    run("systemctl", "enable", "--now", "tailscaled")
    raw_nets = []
    for r in cfg.get("routes", []):
        try:
            n = ipaddress.ip_network(str(r), strict=False)
        except ValueError:
            die(f"Tailscale: rede {r} inválida.")
        if n.version != 4:
            die(f"Tailscale: apenas rotas IPv4 são suportadas ({r}).")
        raw_nets.append(n)
    nets = [str(n) for n in ipaddress.collapse_addresses(raw_nets)]
    # accept-dns/routes desligados: a rede do Tailscale não muda o DNS nem as rotas do gateway
    args = ["tailscale", "up", "--reset", "--accept-dns=false", "--accept-routes=false", "--timeout=12s", f"--advertise-routes={','.join(nets)}", f"--advertise-exit-node={'true' if cfg.get('exit_node') else 'false'}"]
    rc, out, err = run(*args, timeout=30)
    login = re.search(r"https://login\.tailscale\.com/\S+", out + err)
    fwd = [f'iifname "tailscale0" oifname "{lan}" ip daddr {{ {", ".join(nets)} }} {LOG}'] if nets else []
    if cfg.get("exit_node") and wan and wan != lan:
        fwd.append(f'iifname "tailscale0" oifname "{wan}" {LOG}')
    if rc and not login and "timeout" not in (out + err).lower():
        die("Tailscale: " + (err or out).strip()[:180])
    return ['udp dport 41641 counter accept', 'iifname "tailscale0" icmp type echo-request accept'], fwd, bool(login)


def sync_iface(dev, alias, net_obj, enabled):
    """Registra/atualiza a interface virtual da VPN no backend (nunca interrompe o apply da VPN)."""
    try:
        all_if = gklib.api("/network/interfaces")
        cur = next((x for x in all_if if x.get("name") == dev), None) if isinstance(all_if, list) else None
        if enabled and net_obj is not None:
            ip_str = str(next(net_obj.hosts()))
            mask_str = str(net_obj.netmask)
            payload = {
                **(cur or {}),
                "name": dev,
                "alias": (cur or {}).get("alias") or alias,
                "role": (cur or {}).get("role") or "VPN",
                "interface_type": "virtual",
                "addressing_mode": "Manual",
                "status": "Connected",
                "manual_ip": ip_str,
                "manual_netmask": mask_str,
            }
            if cur and cur.get("id") is not None:
                gklib.api(f"/network/interfaces/{cur['id']}", method="PUT", body=payload)
            else:
                gklib.api("/network/interfaces", method="POST", body=payload)
        elif enabled:
            payload = {
                **(cur or {}),
                "name": dev,
                "alias": (cur or {}).get("alias") or alias,
                "role": (cur or {}).get("role") or "VPN",
                "interface_type": "virtual",
                "addressing_mode": "Manual",
                "status": "Connected",
            }
            if cur and cur.get("id") is not None:
                gklib.api(f"/network/interfaces/{cur['id']}", method="PUT", body=payload)
            else:
                gklib.api("/network/interfaces", method="POST", body=payload)
        elif cur and cur.get("id") is not None:
            payload = {
                **cur,
                "interface_type": "virtual",
                "status": "Disconnected",
            }
            gklib.api(f"/network/interfaces/{cur['id']}", method="PUT", body=payload)
    except (SystemExit, Exception) as e:
        print(f"aviso: não foi possível sincronizar interface {dev} no backend: {e}", flush=True)


def main():
    os.umask(0o022)
    cfg = gklib.settings("vpn")
    if not isinstance(cfg, dict):
        die("Configuração da VPN inválida.")
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    lan, ip = gklib.mgmt()
    wan = gklib.wan()
    taken = [(d, i.network) for d, i in gklib.connected() if not d.startswith(("gk-", "tailscale"))]
    lan_nets = [i.network for d, i in gklib.connected() if d == lan]
    dns_cfg = gklib.settings("dns")
    if not isinstance(dns_cfg, dict):
        dns_cfg = {}
    if dns_cfg.get("serve"):
        dns = [ip]
    else:
        dns = []
        for x in dns_cfg.get("internal_servers", []):
            try:
                addr = ipaddress.ip_address(str(x).strip())
            except ValueError:
                continue
            if addr.version == 4:
                dns.append(str(addr))
    wg, ov, ts = (cfg.get(k) or {} for k in ("wireguard", "openvpn", "tailscale"))
    host(wg.get("endpoint"))
    pub, i1, f1, n1, p1 = wireguard(wg, taken, lan, wan)
    i2, f2, n2, p2 = openvpn(ov, taken, lan, wan, lan_nets, dns)
    i3, f3, login = tailscale(ts, lan, wan)
    # as máquinas da LAN respondem ao gateway delas, que pode ser outro: a origem da VPN sai com o IP deste gateway
    nat = "".join(f'        ip saddr {n} oifname {{ "{lan}"' + (f', "{wan}"' if wan and wan != lan else "") + " } counter masquerade\n" for n in (n1, n2) if n)
    text = "table ip gk_vpn\ndelete table ip gk_vpn\n"
    if nat:
        text += f'table ip gk_vpn {{\n    chain post {{\n        type nat hook postrouting priority 90; policy accept;\n{nat}    }}\n    chain mss {{\n        type filter hook forward priority -150; policy accept;\n        oifname {{ "{WG}", "{OV}" }} tcp flags syn tcp option maxseg size set rt mtu\n        iifname {{ "{WG}", "{OV}" }} tcp flags syn tcp option maxseg size set rt mtu\n    }}\n}}\n'
    rc, _, err = run("nft", "-f", "-", stdin=text)
    if rc:
        die("NAT da VPN recusado: " + err[:150])
    write(NAT, text)
    gklib.ext_set("vpn", i1 + i2 + i3, f1 + f2 + f3)
    state = f"{DIR}/ports.json"
    norm_port = lambda x: (x["port"], x.get("dst", "any")) if isinstance(x, dict) else (str(x), "any")
    before = [norm_port(x) for x in (json.load(open(state)) if os.path.exists(state) else [])]
    now = [norm_port(x) for x in (p1, p2, "41641/udp" if ts.get("enabled") else None) if x]
    for pt, dst in before:
        if (pt, dst) not in now:
            ufw([pt], False, dst=dst)
    for pt, dst in now:
        if (pt, dst) not in before:
            ufw([pt], True, note="VPN GateKeeper", dst=dst)
    write(state, json.dumps([{"port": pt, "dst": dst} if dst != "any" else pt for pt, dst in now]))
    write(f"{STATE}/vpn.json", json.dumps({"wg_pubkey": pub, "lan": [str(n) for n in lan_nets], "applied_at": time.time()}), 0o640, "ngfw")
    sync_iface(WG, "VPN WireGuard", n1, bool(n1))
    sync_iface(OV, "VPN SSL", n2, bool(n2))
    sync_iface("tailscale0", "VPN Tailscale", None, bool(ts.get("enabled")))
    if n1 or n2:
        open("/proc/sys/net/ipv4/ip_forward").read().strip() == "1" or print("Atenção: o gateway está desligado em Regras e políticas; a VPN conecta, mas não alcança a rede.")
    if dns_cfg.get("serve"):     # o Unbound só responde às redes da VPN depois de regerado
        write(f"{STATE}/requests/dnsnet-apply", "")
    run("/usr/bin/python3", "-I", f"{os.path.dirname(os.path.abspath(__file__))}/ids.py", "refresh")
    on = [x for x, y in (("WireGuard", n1), ("VPN SSL", n2), ("Tailscale", ts.get("enabled"))) if y]
    print("VPN aplicada: " + (", ".join(on) or "tudo desligado") + ("." if not login else ". O Tailscale aguarda o login."))


main()
