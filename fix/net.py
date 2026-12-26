#!/usr/bin/env python3
"""Aplica Rede > Interfaces no netplan. Roda como root, chamado por gk-ngfw-fix (net-apply/-confirm/-rollback).

Lê settings/interfaces.json (gravado pelo painel, tratado como entrada não confiável). Só mexe nas placas cujo
resultado muda. Mudança na placa de gerência fica pendente: sem "confirmar" no prazo (ou se a máquina reiniciar
antes), tudo volta ao que era.
"""
import copy, glob, ipaddress, json, os, re, shutil, stat, subprocess, sys, time
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gklib import hold, limited, plain

STATE = os.environ.get("GK_FIX_STATE", "/var/lib/gk-ngfw-fix")
ROOT = os.environ.get("GK_NET_ROOT", "")            # só para ensaio: árvore falsa, nada é aplicado
TIMEOUT = int(os.environ.get("GK_NET_TIMEOUT", "300"))
SETTINGS = f"{STATE}/settings/interfaces.json"
PENDING = f"{STATE}/netpending/meta.json"
PUBLIC = f"{STATE}/net-pending.json"                 # o que o painel pode ver da pendência
NETPLAN = f"{ROOT}/etc/netplan"
OURS = f"{NETPLAN}/90-gk-ngfw.yaml"
UNIT = "/etc/systemd/system/ngfw-frontend.service"
LISTEN = f"{ROOT}/etc/systemd/system/ngfw-frontend.service.d/gk-listen.conf"
TIMER = "gk-ngfw-net-timer"


def die(msg):
    print(msg)
    sys.exit(1)


def sh(*cmd, check=False):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=90).stdout
    except subprocess.TimeoutExpired:
        print(f"{cmd[0]} não respondeu em 90 s.")
        return ""


def read_settings():
    try:
        fd = os.open(SETTINGS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
            die("Arquivo de configuração das interfaces recusado.")
        data = json.load(f)
    return data.get("ifaces", {}) if isinstance(data, dict) else {}


def family(value):
    try:
        return ipaddress.ip_interface(str(value)).version
    except ValueError:
        return 0


def addr_of(a):
    return next(iter(a)) if isinstance(a, dict) else a


def dns_list(text, version, name):
    out = []
    for x in re.split(r"[\s,;]+", str(text or "").strip()):
        if not x:
            continue
        try:
            ip = ipaddress.ip_address(plain(x))
        except ValueError:
            die(f"{name}: DNS inválido.")
        if ip.version != version:
            die(f"{name}: o DNS {ip} não é IPv{version}.")
        out.append(str(ip))
    return out


def parse_static(name, cfg, version):
    try:
        i = ipaddress.ip_interface(plain(cfg.get("address", "")))
        gw = ipaddress.ip_address(plain(cfg["gateway"])) if str(cfg.get("gateway") or "").strip() else None
    except ValueError:
        die(f"{name}: endereço ou gateway IPv{version} inválido.")
    if i.version != version or "/" not in str(cfg.get("address", "")):
        die(f"{name}: informe o endereço IPv{version} com o prefixo (ex.: {'192.168.1.1/24' if version == 4 else 'fd00:1::1/64'}).")
    ip, net = i.ip, i.network
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or (version == 6 and ip.is_link_local):
        die(f"{name}: {ip} não pode ser usado numa interface.")
    if version == 4 and (not 8 <= net.prefixlen <= 31 or (net.prefixlen < 31 and ip in (net.network_address, net.broadcast_address))):
        die(f"{name}: {i} não é um endereço de estação válido.")
    if version == 6 and net.prefixlen < 16:
        die(f"{name}: prefixo IPv6 curto demais.")
    if gw and (gw.version != version or gw == ip or (gw not in net and not (version == 6 and gw.is_link_local))):
        die(f"{name}: o gateway {gw} não está na rede {net}.")
    return i, gw


def set_family(entry, name, version, cfg, management):
    """Troca na entrada do netplan só o que é da família pedida."""
    mode = cfg.get("mode")
    allowed = ("static", "dhcp") if version == 4 and management else ("static", "dhcp", "off") if version == 4 else ("static", "dhcp", "off", "auto")
    if mode not in allowed:
        die(f"{name}: modo IPv{version} não permitido{' na placa de gerência' if management else ''}.")
    addresses = [a for a in entry.get("addresses", []) if family(addr_of(a)) != version]
    old_routes = entry.get("routes", [])
    is_default = lambda r: str(r.get("to")) in ("default", "0.0.0.0/0", "::/0") and family(r.get("via")) == version
    routes = [r for r in old_routes if not is_default(r)]
    entry.pop(f"gateway{version}", None)
    entry.pop(f"dhcp{version}-overrides", None)
    if version == 4:
        entry["dhcp4"] = mode == "dhcp"
    else:
        entry["dhcp6"] = mode == "dhcp"
        entry["accept-ra"] = mode in ("auto", "dhcp")
        entry["link-local"] = [] if mode == "off" else ["ipv6"]
    if mode == "dhcp" and not management:
        entry[f"dhcp{version}-overrides"] = {"route-metric": 200, "use-dns": False}
    net = None
    if mode == "static":
        i, gw = parse_static(name, cfg, version)
        net = i.network
        addresses.append(str(i))
        if gw:
            route = {"to": "default" if version == 4 else "::/0", "via": str(gw)}
            if not management:
                route["metric"] = 200
            routes.append(route)
    dns = dns_list(cfg.get("dns"), version, name) if mode != "off" else []
    ns = entry.get("nameservers", {})
    if "dns" in cfg or mode == "off":
        keep = [a for a in ns.get("addresses", []) if family(a) != version]
        ns["addresses"] = keep + dns
        if ns["addresses"] or ns.get("search"):
            entry["nameservers"] = ns
        else:
            entry.pop("nameservers", None)
    for key, value in (("addresses", addresses), ("routes", routes)):
        if value:
            entry[key] = value
        else:
            entry.pop(key, None)
    return net


def load(path):
    with open(path) as f:
        return yaml.safe_load(f) or {}


def connected_nets(exclude):
    nets = []
    for a in json.loads(sh("ip", "-j", "addr", "show") or "[]"):
        if a.get("ifname") in exclude or a.get("ifname") == "lo":
            continue
        for i in a.get("addr_info", []):
            if i.get("scope") == "global":
                nets.append((a["ifname"], ipaddress.ip_interface(f'{i["local"]}/{i["prefixlen"]}').network))
    return nets


def plan():
    """Devolve ({arquivo: documento novo}, placas alteradas, é crítico?, placas de gerência)."""
    nics = [n for n in os.listdir("/sys/class/net") if os.path.exists(f"/sys/class/net/{n}/device") and re.match(r"^[A-Za-z0-9_.-]{1,15}$", n)]
    uplinks = {p[0] for p in (l.split() for l in open("/proc/net/route").read().splitlines()[1:]) if p[1] == "00000000"} & set(nics)
    # gerência = placa com o IP em que o painel atende (ela pode não ter gateway: a saída fica na WAN)
    listen = current_listen()
    mgmt = {n for n in nics if any(a.split("/")[0] == listen for a in addresses(n))} or uplinks
    docs = {p: load(p) for p in sorted(glob.glob(f"{NETPLAN}/*.yaml"))}
    where = {}                                       # placa -> (arquivo, chave) fora do nosso arquivo
    for path, doc in docs.items():
        for key, e in (doc.get("network", {}).get("ethernets") or {}).items():
            dev = (e or {}).get("set-name") or key
            if path != OURS:
                where[dev] = (path, key)
    changed_docs, changed, new_nets, critical = {}, [], [], False
    for name, cfg in sorted(read_settings().items()):
        if name not in nics or not isinstance(cfg, dict):
            continue
        path, key = where.get(name, (OURS, name))
        doc = changed_docs.get(path) or copy.deepcopy(docs.get(path) or {"network": {"version": 2}})
        eths = doc.setdefault("network", {}).setdefault("ethernets", {})
        before = eths.get(key) or {}
        entry = copy.deepcopy(before)
        if path == OURS:
            entry["optional"] = True
        nets = [set_family(entry, name, v, cfg[f"ipv{v}"], name in mgmt) for v in (4, 6) if isinstance(cfg.get(f"ipv{v}"), dict)]
        if entry == before:
            continue
        eths[key] = entry
        changed_docs[path] = doc
        changed.append(name)
        new_nets += [(name, n) for n in nets if n]
        critical |= name in mgmt or name in uplinks or path != OURS
    others = connected_nets(set(changed)) + new_nets
    for name, net in new_nets:
        for other, o in others:
            if other != name and o.version == net.version and net.overlaps(o):
                die(f"{name}: a rede {net} se sobrepõe a {o}, já usada por {other}.")
    return changed_docs, changed, critical, mgmt


def write(path, text, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode), "w") as f:
        f.write(text)
        os.fchmod(f.fileno(), mode)
    os.replace(tmp, path)


def snapshot(paths):
    return {p: (open(p).read() if os.path.exists(p) else None) for p in paths}


def restore(files):
    for path, text in files.items():
        if text is None:
            if os.path.exists(path):
                os.remove(path)
        else:
            write(path, text, 0o600 if path.endswith(".yaml") else 0o644)


def generate():
    args = ["netplan", "generate"] + (["--root-dir", ROOT] if ROOT else [])
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        print("O netplan não respondeu em 90 s.")
        return False
    if r.returncode:
        print(r.stderr.strip()[-600:])
    return r.returncode == 0


def link_local_of(dev):
    mac = bytearray.fromhex(open(f"/sys/class/net/{dev}/address").read().strip().replace(":", ""))
    mac[0] ^= 2
    return str(ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + bytes(mac[:3]) + b"\xff\xfe" + bytes(mac[3:])))


def wants_link_local(dev):
    for path in glob.glob(f"{NETPLAN}/*.yaml"):
        for key, e in (load(path).get("network", {}).get("ethernets") or {}).items():
            if ((e or {}).get("set-name") or key) == dev and (e or {}).get("link-local") == []:
                return False
    return True


def reconfigure(devices):
    sh("networkctl", "reload")
    for d in devices:
        # só os globais: o link-local o kernel não recria sozinho depois de apagado
        sh("ip", "addr", "flush", "dev", d, "scope", "global")
        sh("networkctl", "reconfigure", d)
    time.sleep(3)
    for d in devices:
        if not wants_link_local(d):
            sh("ip", "-6", "addr", "flush", "dev", d, "scope", "link")
        elif '"scope":"link"' not in sh("ip", "-j", "-6", "addr", "show", "dev", d):
            sh("ip", "addr", "add", f"{link_local_of(d)}/64", "dev", d, "scope", "link")


def addresses(dev, version=4):
    for a in json.loads(sh("ip", "-j", f"-{version}", "addr", "show", "dev", dev) or "[]"):
        return [f'{i["local"]}/{i["prefixlen"]}' for i in a.get("addr_info", []) if i.get("scope") == "global"]
    return []


def base_listen():
    m = re.search(r"^ExecStart=.* -H (\S+)(?:\s|$)", open(UNIT).read(), re.M)
    return m.group(1) if m else ""


def current_listen():
    if os.path.exists(LISTEN):
        m = re.search(r" -H (\S+)(?:\s|$)", open(LISTEN).read())
        if m:
            return m.group(1)
    return base_listen()


def set_listen(ip):
    """O painel escuta num IP fixo: acompanha a troca de endereço da placa de gerência."""
    if ip == base_listen():
        if os.path.exists(LISTEN):
            os.remove(LISTEN)
    else:
        line = next(l for l in open(UNIT).read().splitlines() if l.startswith("ExecStart="))
        write(LISTEN, "# Gerado por gk-ngfw-fix net-apply\n[Service]\nExecStart=\n" + re.sub(r" -H \S+(?=\s|$)", f" -H {ip}", line) + "\n", 0o644)


def restart_panel():
    sh("systemctl", "daemon-reload")
    sh("systemctl", "restart", "ngfw-frontend")
    if sh("systemctl", "is-active", "squid").strip() == "active":
        # com prazo: se o proxy ou o DNS emperrar, a mudança de rede (ou o desfazer) termina mesmo assim
        if limited(["/usr/local/sbin/gk-ngfw-fix", "fix", "proxy-apply"], 120):
            print("O proxy não foi reconfigurado; aplique de novo em Web > Proxy.")
    if os.path.exists("/etc/unbound/unbound.conf.d/gk-ngfw-lan.conf"):
        if limited(["python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "dnsnet.py")], 120):
            print("O DNS da rede não foi reconfigurado; aplique de novo em Rede > DNS.")


def undo(meta):
    restore(meta["files"])
    generate()
    reconfigure(meta["devices"])
    for net, port in meta.get("ufw", []):
        sh("ufw", "delete", "allow", "from", net, "to", "any", "port", port, "proto", "tcp")
    if meta.get("panel_moved"):
        time.sleep(3)
        restart_panel()


def clear_pending():
    for p in (PENDING, PUBLIC):
        if os.path.exists(p):
            os.remove(p)


def apply():
    if os.path.exists(PENDING):
        die("Há uma mudança aguardando confirmação. Confirme, desfaça ou espere o prazo.")
    docs, changed, critical, mgmt = plan()
    if not changed:
        print("Nada a aplicar: a rede já está como o cadastrado.")
        return
    files = snapshot(list(docs) + [LISTEN])
    backup = f"{STATE}/netplan-original"
    if not ROOT and not os.path.isdir(backup):
        shutil.copytree(NETPLAN, backup)
    header = "# Gerado por gk-ngfw-fix net-apply (Rede > Interfaces).\n"
    for path, doc in docs.items():
        write(path, header + yaml.safe_dump(doc, sort_keys=False, default_flow_style=False), 0o600)
    if not generate():
        restore(files)
        generate()
        die("O netplan recusou a configuração; a anterior foi mantida.")
    if ROOT:
        print(f"ensaio ok: {changed} crítico={critical}")
        return
    listen = current_listen()
    mgmt_dev = next((d for d in mgmt if any(a.split("/")[0] == listen for a in addresses(d))), None)
    meta = {"files": files, "devices": changed, "ufw": [], "panel_moved": False, "deadline": time.time() + TIMEOUT}
    if critical:
        # grava a pendência e arma o relógio ANTES de mexer na rede
        os.makedirs(os.path.dirname(PENDING), mode=0o700, exist_ok=True)
        write(PENDING, json.dumps(meta), 0o600)
        sh("systemctl", "stop", f"{TIMER}.timer")
        sh("systemctl", "reset-failed", f"{TIMER}.service", f"{TIMER}.timer")
        armed = subprocess.run(["systemd-run", f"--unit={TIMER}", f"--on-active={TIMEOUT}", "/usr/local/sbin/gk-ngfw-fix", "fix", "net-rollback"], capture_output=True)
        if armed.returncode:
            restore(files)
            generate()
            clear_pending()
            die("Não foi possível armar o desfazer automático; nada foi aplicado.")
    reconfigure(changed)
    time.sleep(5)
    url = f"https://{listen}"
    if mgmt_dev in changed:
        new = []
        for _ in range(25):
            new = addresses(mgmt_dev)
            if new:
                break
            time.sleep(1)
        if not new:
            sh("systemctl", "stop", f"{TIMER}.timer")
            undo(meta)
            clear_pending()
            die(f"{mgmt_dev} ficou sem endereço IPv4; a configuração anterior foi restaurada.")
        if listen not in [a.split("/")[0] for a in new]:
            ip = new[0].split("/")[0]
            net = str(ipaddress.ip_interface(new[0]).network)
            url = f"https://{ip}"
            ports = ["22", "443", "8091"] + (["3128"] if sh("systemctl", "is-active", "squid").strip() == "active" else [])
            for port in ports:
                # só registra para desfazer a regra que não existia
                if "Skipping" not in sh("ufw", "allow", "from", net, "to", "any", "port", port, "proto", "tcp"):
                    meta["ufw"].append([net, port])
            set_listen(ip)
            meta["panel_moved"] = True
            write(PENDING, json.dumps(meta), 0o600)
            restart_panel()
    result = "  ".join(f"{d}: {', '.join(addresses(d) + addresses(d, 6)) or 'sem endereço'}" for d in changed)
    if not sh("ip", "route", "show", "default").strip():
        result += "  ATENÇÃO: nenhuma placa tem gateway; o servidor está sem saída para a internet."
    if critical and not os.path.exists(PENDING):
        die("A mudança demorou demais e já foi desfeita.")
    if critical:
        write(PUBLIC, json.dumps({"deadline": meta["deadline"], "url": url}), 0o640)
        shutil.chown(PUBLIC, "root", "ngfw")
        print(f"Aplicado, AGUARDANDO CONFIRMAÇÃO em {TIMEOUT // 60} min em {url}. {result}")
    else:
        print(f"Configuração aplicada. {result}")


def confirm():
    if not os.path.exists(PENDING):
        die("Não há mudança aguardando confirmação (o prazo pode ter acabado).")
    sh("systemctl", "stop", f"{TIMER}.timer")
    clear_pending()
    print("Configuração de rede confirmada.")


def rollback():
    if not os.path.exists(PENDING):
        print("Nada a desfazer.")
        return
    with open(PENDING) as f:
        meta = json.load(f)
    sh("systemctl", "stop", f"{TIMER}.timer")
    undo(meta)
    clear_pending()
    print("Mudança de rede desfeita: a configuração anterior voltou.")


os.makedirs(f"{STATE}/netpending", mode=0o700, exist_ok=True)
with open(f"{STATE}/netpending/lock", "w") as lock:
    hold(lock, 60 if sys.argv[1] == "rollback" else 300, force=sys.argv[1] == "rollback")
    {"apply": apply, "confirm": confirm, "rollback": rollback}[sys.argv[1]]()
