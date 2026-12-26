#!/usr/bin/env python3
"""Aplica as regras de firewall no kernel e liga o roteamento. Roda como root, chamado por gk-ngfw-fix (fw-*).

O Open-NGFW só GERA o conjunto nftables. Aqui ele é corrigido, validado e carregado nas NOSSAS tabelas (as demais ficam
intactas). Toda aplicação fica pendente: sem "confirmar" no prazo volta ao que era. Só o confirmado sobrevive ao boot.

Ordem importa: o encaminhamento só é ligado depois das regras carregadas e é desligado antes de removê-las, para o
gateway nunca rotear sem filtro.
"""
import grp, hashlib, ipaddress, json, os, re, shutil, subprocess, sys, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib, ruleextra

os.environ["TZ"] = "UTC"                                  # o nft converte horas pelo fuso; as regras já saem em UTC

STATE = os.environ.get("GK_FIX_STATE", "/var/lib/gk-ngfw-fix")
DIR = f"{STATE}/firewall"
PENDING, ACTIVE, CANDIDATE = f"{DIR}/pending.json", f"{DIR}/active.nft", f"{DIR}/candidate.nft"
PUBLIC = f"{STATE}/firewall.json"                       # o que o painel pode ver
TIMEOUT = int(os.environ.get("GK_FW_TIMEOUT", "300"))
TIMER = "gk-ngfw-fw-timer"
ENV = "/opt/open-ngfw/run/frontend.env"
TABLES = ("inet open_ngfw", "ip open_ngfw_nat")
PREAMBLE = "".join(f"table {t}\ndelete table {t}\n" for t in TABLES)
FWD = "/proc/sys/net/ipv4/ip_forward"
LOG = 'log prefix "gk:{}:{} " group 5'                    # NFLOG -> ulogd2 -> /var/log/gk-firewall/traffic.json
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4")]


def die(msg):
    print(msg)
    sys.exit(1)


def run(*cmd, stdin=None):
    try:
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]} não respondeu em 120 s"
    return r.returncode, r.stdout, r.stderr


def fetch():
    env = {}
    for l in open(ENV):
        m = re.match(r"^([A-Z_]+)=(.*)$", l.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    url = env.get("OPEN_NGFW_BACKEND_URL", "http://127.0.0.1:3000").rstrip("/")
    if not re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?$", url):
        die("backend fora do loopback recusado")
    req = urllib.request.Request(url + "/api/firewall/export-ruleset?backend=nftables", headers={"Authorization": "Bearer " + env.get("OPEN_NGFW_API_TOKEN", "")})
    try:
        return json.load(urllib.request.urlopen(req, timeout=20))["ruleset"]
    except Exception:
        die("Não foi possível obter as regras do Open-NGFW.")


def fingerprint(raw, zones=None, ips=None, extra=""):
    """Identidade das regras sem o conteúdo das listas, que muda sozinho a cada sincronização. Trocar uma placa de zona conta."""
    used = "".join(f"\n{z}={','.join(m)}" for z, m in sorted((zones or {}).items()) if f'ifname "{z}"' in raw)
    if ips is not None:                                     # modo IPS: trocar o que é inspecionado também conta
        used += "\nips=" + ",".join(ips)
    return hashlib.sha256((re.sub(r"elements = \{.*?\}", "", raw, flags=re.S) + used + extra).encode()).hexdigest()[:16]


def zone_map(regs):
    """Zona -> placas (função cadastrada em Rede > Interfaces). Nome igual ao de uma placa é sempre a placa."""
    nics, out = {r["name"] for r in regs}, {}
    for r in regs:
        z = r.get("role") or ""
        if re.fullmatch(r"[A-Z][A-Z0-9_-]{0,14}", z) and z not in nics and re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", r["name"]):
            out.setdefault(z, []).append(r["name"])
    return {z: sorted(m) for z, m in out.items()}


def expand_zones(raw, zones):
    """Regra que cita a zona passa a valer para todas as placas dela. Zona vazia fica como está e não casa com nada."""
    return re.sub(r'\b([io]ifname) "([^"]+)"', lambda m: m[0] if m[2] not in zones else f'{m[1]} {{ {", ".join(json.dumps(i) for i in zones[m[2]])} }}', raw)


def mgmt_iface():
    listen = ""
    for p in ("/etc/systemd/system/ngfw-frontend.service.d/gk-listen.conf", "/etc/systemd/system/ngfw-frontend.service"):
        m = os.path.exists(p) and re.search(r"^ExecStart=.* -H (\S+)(?:\s|$)", open(p).read(), re.M)
        if m:
            listen = m.group(1)
            break
    for a in json.loads(run("ip", "-j", "-4", "addr")[1] or "[]"):
        if any(i.get("local") == listen for i in a.get("addr_info", [])):
            return a["ifname"]
    die("Não identifiquei a placa de gerência; nada foi aplicado.")


def clean_set(m):
    keep = []
    for e in (x.strip() for x in m.group(1).split(",")):
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            continue
        # listas como a FireHOL trazem as faixas privadas: bloqueariam a própria rede
        if net.version == 4 and not any(net.overlaps(p) for p in PRIVATE):
            keep.append(str(net))
    return "elements = { " + ", ".join(keep or ["192.0.2.0/24"]) + " }"


def order_of(rules, nats):
    """Ordem em que o Open-NGFW escreve as regras de cada cadeia: é o que liga cada linha ao id cadastrado."""
    on = sorted((r for r in rules if r.get("enabled")), key=lambda r: (r["priority"], int(r["id"])))
    seq = {c: [r["id"] for r in on if r["direction"] == d] for c, d in (("input", "Inbound"), ("forward", "Both"), ("output", "Outbound"))}
    pre, post = [], []
    for n in (n for n in nats if n.get("enabled")):
        tag = re.sub(r"[^a-z0-9]", "", str(n["id"]).lower())[:12]
        if n["nat_type"] in ("DNAT", "OneToOne"):
            both = n["nat_type"] == "DNAT" and n.get("protocol", "").upper() == "TCP/UDP" and (n.get("original_port_spec") or n.get("original_port"))
            pre += [tag] * (2 if both else 1)
        if n["nat_type"] in ("SNAT", "OneToOne"):
            post.append(tag)
    return seq, pre, post


def counters_now():
    """Valores atuais, para a recarga não zerar os contadores."""
    out = {}
    for fam, t in (("inet", "open_ngfw"), ("ip", "open_ngfw_nat")):
        rc, txt, _ = run("nft", "-j", "list", "counters", "table", fam, t)
        for o in json.loads(txt)["nftables"] if rc == 0 and txt else []:
            if "counter" in o:
                out[o["counter"]["name"]] = (o["counter"]["packets"], o["counter"]["bytes"])
    return out


def declare(names, old):
    return "".join("    counter %s { packets %d bytes %d }\n" % ((n,) + tuple(old.get(n, (0, 0)))) for n in names)


def number(text, rules, nats, old):
    """Contadores por regra. O filtro só vê o primeiro pacote de cada conexão; o resto é somado pela marca da conexão."""
    seq, pre, post = order_of(rules, nats)
    lines, chain, seen, out = text.splitlines(), "", {"input": 0, "forward": 0, "output": 0}, []
    ids = []
    for line in lines:
        m = re.match(r"\s*chain (\w+) \{", line)
        if m:
            chain = m.group(1)
        m = re.match(r"(\s+.*?)counter (accept|reject\b.*|drop|queue\b.*)$", line)
        if m and chain in seen and "comment" not in line and "@" not in line:
            i = seen[chain]
            seen[chain] += 1
            if i < len(seq[chain]):
                rid = seq[chain][i]
                ids.append(rid)
                line = f'{m[1]}ct mark set {rid} counter name "r{rid}_o" {m[2]} comment "gk-rule:{rid}"'
        out.append(line)
    if any(seen[c] != len(seq[c]) for c in seen):
        return text, []                                     # formato inesperado: melhor sem contador do que contador trocado
    body = "\n".join(out) + "\n"
    if ids:
        maps = "".join(f'        ct state established,related ct direction {d} counter name ct mark map {{ {", ".join(f"""{i} : "r{i}_{s}\"""" for i in ids)} }}\n' for d, s in (("original", "o"), ("reply", "r")))
        body = re.sub(r"(        ct state established,related (?!ct ))", lambda m: maps + m[1], body)
    names = [f"r{i}_{s}" for i in ids for s in "or"]
    body = body.replace("table inet open_ngfw {\n", "table inet open_ngfw {\n" + declare(names, old), 1)
    head, sep, nat = body.partition("table ip open_ngfw_nat {\n")
    a, sep2, b = nat.partition("chain postrouting")
    def tagged(part, tags, verbs):
        pat = rf"^\s+.*\b(?:{verbs}) to .*$|^\s+(?:ip saddr \S+ (?:\S+ )?)?masquerade$"
        found = re.findall(pat, part, re.M)
        if len([f for f in found if "oifname" not in f]) < len(tags):
            return part, []
        it, used = iter(tags), []
        def one(m):
            t = next(it, None)
            if t is None or "oifname" in m[0]:
                return m[0]
            used.append(t)
            return re.sub(rf"\b((?:{verbs}) to |masquerade$)", lambda k: f'counter name "n{t}" {k[1]}', m[0], count=1)
        return re.sub(pat, one, part, flags=re.M), used
    a, u1 = tagged(a, pre, "dnat")
    b, u2 = tagged(b, post, "snat")
    return head + sep + declare(sorted({f"n{t}" for t in u1 + u2}), old) + a + sep2 + b, ids


def ips_scope(raw, regs):
    """Placas que passam pelo Suricata no modo IPS; None quando o conjunto não usa a fila."""
    if not re.search(r"\bqueue num \d+", raw):
        return None
    import ids
    return ids.scope(regs)[2]


def ips_chain(text, ifaces):
    """Só o que entra ou sai pelas placas escolhidas vai para a fila do Suricata; o resto liberado passa direto."""
    q = re.search(r"\bqueue num \d+(?: bypass)?", text)
    if ifaces is None or not q:
        return text
    on = "{ " + ", ".join(json.dumps(i) for i in ifaces) + " }"
    body = "".join(f"        {d}ifname {on} {q[0]}\n" for d in "io") if ifaces else ""
    text = re.sub(r"\bqueue num \d+(?: bypass)?", "goto gk_ips", text)
    return text.replace("table inet open_ngfw {\n", "table inet open_ngfw {\n    chain gk_ips {\n" + body + "        accept\n    }\n", 1)


def transform(raw, mgmt, rules=(), nats=(), old=None, zones=None, ips=None):
    # recusa diretivas perigosas (inclusive após ";") e qualquer tabela fora de TABLES
    for l in raw.splitlines():
        code = l.split("#", 1)[0]
        if re.search(r"\b(include|flush|define|redefine|undefine)\b", code):
            die("Diretiva nftables proibida recusada.")
        for tm in re.finditer(r"\b(?:delete\s+)?table\s+(\S+)\s+(\S+)", code):
            if f"{tm.group(1)} {tm.group(2)}" not in TABLES:
                die(f"Tabela nftables não permitida recusada: {tm.group(1)} {tm.group(2)}")
    raw = expand_zones(number(raw, rules, nats, old or {})[0], zones or {})
    raw = re.sub(r"elements = \{(.*?)\}", clean_set, raw, flags=re.S)
    # quem é descartado passa por uma cadeia que registra com teto (um ataque não enche o disco) e descarta;
    # só o que é endereçado a nós: numa rede deste tamanho o broadcast afogaria o log
    def sink(name, label, verdict="drop"):
        return f"    chain {name} {{\n        meta pkttype host limit rate 100/second burst 200 packets {LOG.format('D', label)}\n        counter {verdict}\n    }}"
    out, chain, dyn, guarded = [], "", [], False
    sinks = {"gk_drop_default": sink("gk_drop_default", "default")}
    for line in raw.splitlines():
        m = re.match(r"\s*chain (\w+) \{", line)
        if m:
            chain = m.group(1)
        # limite de DoS por ORIGEM; como vem, 250 conexões/s seriam divididas entre a rede inteira
        m = re.match(r"(\s+)(.*?) ?limit rate over (\d+)/second burst (\d+) packets counter (drop|reject) (comment \"DoS: .*)$", line)
        if m:
            name = f"gk_dos_{len(dyn)}"
            dyn.append(f"    set {name} {{\n        type ipv4_addr\n        size 65535\n        flags dynamic,timeout\n        timeout 1m\n    }}")
            sinks[f"gk_dos_{m[5]}"] = sink(f"gk_dos_{m[5]}", "dos", m[5])
            line = f"{m[1]}{m[2]} add @{name} {{ ip saddr limit rate over {m[3]}/second burst {m[4]} packets }} counter goto gk_dos_{m[5]} {m[6]}"
        # antes do UFW na mesma etapa, senão o que ele descarta nunca aparece no log
        line = re.sub(r"(hook (?:input|forward) priority) 0;", r"\1 -5;", line)
        m = re.match(r'(.*)log prefix "OPEN-NGFW (?:RULE #(\d+)|(DNAT)): "(.*)$', line)
        if m:
            allowed = m[3] or re.search(r"\b(accept|queue)\b", m[4])
            line = m[1] + LOG.format("N" if m[3] else "A" if allowed else "D", m[2] or "dnat") + m[4]
        if line == "    }" and chain in ("input", "forward"):
            if chain == "input":
                out.append("        jump gk_ext_in")
            out.append("        goto gk_drop_default")
            chain = ""
        # o cadastro é em Mb/s e o Open-NGFW escreve megabytes
        line = re.sub(r"limit rate over (\d+) mbytes/second", lambda x: f"limit rate over {int(x[1]) * 125} kbytes/second", line)
        out.append(line)
        if chain == "input" and not guarded and "ct state established,related accept" in line:
            out += [f'        iifname "{mgmt}" tcp dport {{ 22, 443 }} {LOG.format("A", "gateway")} counter accept comment "gk: acesso ao gateway"',
                    f'        iifname "{mgmt}" tcp dport 3128 {LOG.format("A", "proxy")} counter accept comment "gk: proxy"',
                    f'        iifname "{mgmt}" tcp dport 8091 counter accept comment "gk: redirecionamento"',
                    f'        iifname "{mgmt}" icmp type echo-request accept comment "gk: ping"',
                    '        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit, echo-request, packet-too-big } accept comment "gk: IPv6"']
            guarded = True
        m = re.match(r"(\s+)ip saddr @(threat_\w+) counter (drop|reject)$", line)
        if m:
            name = f"gk_{m[2]}"
            sinks[name] = sink(name, m[2][:40], m[3])
            out[-1] = f"{m[1]}ip saddr @{m[2]} counter goto {name}"
            if chain == "forward":
                out.append(f"{m[1]}ip daddr @{m[2]} counter goto {name}")     # também impede a rede interna de falar com eles
    ext = gklib.ext_rules()
    for k, c in gklib.CHAINS.items():
        sinks[c] = f"    chain {c} {{\n" + "".join(f"        {r}\n" for r in ext[k]) + "    }"
    joined = "\n".join(out)
    i = joined.index("    chain forward {")
    end = joined.index("\n    }", i)
    j = joined.index("ct state established,related", joined.index("ct state invalid drop", i), end)
    fwd_seg = joined[j:end]
    k = fwd_seg.find("ct state established,related accept")
    if k < 0:
        k = fwd_seg.index("ct state established,related queue")
    j = joined.index("\n", j + k)
    out = (joined[:j] + "\n        jump gk_ext_fwd" + joined[j:]).split("\n")
    if not guarded:
        die("Formato de regras inesperado; nada foi aplicado.")
    text = "\n".join(out) + "\n"
    text = ips_chain(text, ips)
    return text.replace("table inet open_ngfw {\n", "table inet open_ngfw {\n" + "\n".join(dyn + list(sinks.values())) + "\n", 1)


def check(text):
    rc, _, err = run("nft", "-c", "-f", "-", stdin=PREAMBLE + text)
    if rc:
        first = next((l for l in err.splitlines() if "rror" in l), err[:200])
        die("Recusado pelo nftables: " + re.sub(r"^\S+\s*", "", first))


def rulebook():
    return ruleextra.Book(gklib.settings("lists"), gklib.api("/firewall/address-objects"), gklib.api("/firewall/service-objects"))


def build(raw, zones, ips=None, rules=None, book=None, nats=None):
    rules = gklib.api("/rules") if rules is None else rules
    nats = gklib.api("/nat") if nats is None else nats
    try:
        return ruleextra.inject(transform(raw, mgmt_iface(), rules, nats, counters_now(), zones, ips), rules, book or rulebook(), nats)
    except ruleextra.Bad as e:
        die(str(e))


def loaded():
    got = {t: run("nft", "list", "table", *t.split()) for t in TABLES}
    if any(rc == 124 for rc, _, _ in got.values()):         # sem a cópia do que está em uso não haveria para onde voltar
        die("O kernel não respondeu a tempo; nada foi alterado.")
    return {t: out for t, (_, out, _) in got.items()}


def forwarding(on=None):
    if on is not None:
        with open(FWD, "w") as f:
            f.write("1" if on else "0")
        try:                                                # pacotes e bytes por conexão nas telas de monitoramento
            with open("/proc/sys/net/netfilter/nf_conntrack_acct", "w") as f:
                f.write("1")
        except OSError:
            pass
    return open(FWD).read().strip() == "1"


def ufw_routed(value=None):
    cur = re.search(r'^DEFAULT_FORWARD_POLICY="(\w+)"', open("/etc/default/ufw").read(), re.M).group(1)
    if value and value != cur:
        rc, _, err = run("ufw", "default", {"ACCEPT": "allow", "DROP": "deny", "REJECT": "reject"}[value], "routed")
        if rc:
            raise RuntimeError(err)
    return cur


def write(path, text, mode=0o600, group=None):
    tmp = f"{path}.{os.getpid()}.{os.urandom(4).hex()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            # pelo descritor, nunca pelo caminho: em pasta gravável pelo ngfw o nome poderia virar um link para outro arquivo
            os.fchmod(f.fileno(), mode)
            if group:
                os.fchown(f.fileno(), 0, grp.getgrnam(group).gr_gid)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def publish():
    pend = json.load(open(PENDING)) if os.path.exists(PENDING) else None
    meta = json.load(open(f"{DIR}/active.json")) if os.path.exists(f"{DIR}/active.json") else None
    write(PUBLIC, json.dumps({"active": meta, "pending": pend and {"deadline": pend["deadline"], "fingerprint": pend["fingerprint"]}}), 0o640, "ngfw")


def drop_tables():
    run("nft", "-f", "-", stdin=PREAMBLE)


def restore(prev):
    if not prev["forward"]:
        forwarding(False)
    body = "".join(prev["tables"].values())
    if body.strip():
        rc, _, err = run("nft", "-f", "-", stdin=PREAMBLE + body)
        if rc:
            # tenta o último arquivo confirmado; se falhar, mantém fail-closed e sai imediatamente
            if os.path.exists(ACTIVE):
                rc2, _, err2 = run("nft", "-f", "-", stdin=PREAMBLE + open(ACTIVE).read())
                if rc2 == 0:
                    ufw_routed(prev["ufw"])
                    if prev["forward"]:
                        forwarding(True)
                    print("Snapshot anterior falhou; restaurado o último ruleset confirmado.")
                    return
                print((err2 or err)[:300])
            else:
                print(err[:300])
            forwarding(False)
            try:
                ufw_routed("DROP")
            except RuntimeError:
                pass
            return
    else:
        drop_tables()
    ufw_routed(prev["ufw"])
    if prev["forward"] and body.strip():
        forwarding(True)


def disarm():
    run("systemctl", "stop", f"{TIMER}.timer")
    if os.path.exists(PENDING):
        os.remove(PENDING)


def do_check():
    raw, regs = fetch(), gklib.api("/network/interfaces")
    check(build(raw, zone_map(regs), ips_scope(raw, regs)))
    print("O conjunto de regras é válido.")


def do_apply():
    if os.path.exists(PENDING):
        die("Há uma aplicação aguardando confirmação. Confirme, desfaça ou espere o prazo.")
    raw = fetch()
    regs, rules = gklib.api("/network/interfaces"), gklib.api("/rules")
    zones, ips = zone_map(regs), ips_scope(raw, regs)
    book, nats = rulebook(), gklib.api("/nat")
    text = build(raw, zones, ips, rules, book, nats)
    check(text)
    prev = {"tables": loaded(), "forward": forwarding(), "ufw": ufw_routed()}
    write(CANDIDATE, text)
    write(PENDING, json.dumps({"prev": prev, "deadline": time.time() + TIMEOUT, "fingerprint": fingerprint(raw, zones, ips, ruleextra.mark(rules, book, nats))}))
    run("systemctl", "stop", f"{TIMER}.timer")
    run("systemctl", "reset-failed", f"{TIMER}.service", f"{TIMER}.timer")
    if run("systemd-run", f"--unit={TIMER}", f"--on-active={TIMEOUT}", "/usr/local/sbin/gk-ngfw-fix", "fix", "fw-rollback")[0]:
        disarm()
        die("Não foi possível armar o desfazer automático; nada foi aplicado.")
    try:
        rc, _, err = run("nft", "-f", "-", stdin=PREAMBLE + text)
        if rc:
            raise RuntimeError(err[:200])
        ufw_routed("ACCEPT")                                # quem filtra o que atravessa é a nossa cadeia forward (padrão: descartar)
        forwarding(True)
    except Exception as e:
        restore(prev)
        disarm()
        publish()
        die(f"Falha ao carregar; tudo voltou ao que era. {e}")
    publish()
    n = len(re.findall(r"^\s+.*OPEN-NGFW RULE|^\s+(?:iifname|oifname|ip |tcp |udp |meta |th ).*counter (?:accept|drop|reject|queue)", text, re.M))
    print(f"Regras aplicadas e roteamento ligado, AGUARDANDO CONFIRMAÇÃO por {max(1, TIMEOUT // 60)} min. ({n} linhas de filtro)")


def do_confirm():
    if not os.path.exists(PENDING):
        die("Não há aplicação aguardando confirmação (o prazo pode ter acabado).")
    pend = json.load(open(PENDING))
    os.replace(CANDIDATE, ACTIVE)
    write(f"{DIR}/active.json", json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "fingerprint": pend["fingerprint"]}))
    disarm()
    run("systemctl", "enable", "gk-ngfw-firewall.service")
    publish()
    print("Regras confirmadas: valem também depois de reiniciar.")


def do_rollback():
    if not os.path.exists(PENDING):
        print("Nada a desfazer.")
        return
    restore(json.load(open(PENDING))["prev"])
    disarm()
    publish()
    print("Regras desfeitas: voltou o que estava antes.")


def do_off():
    forwarding(False)
    drop_tables()
    ufw_routed("DROP")
    disarm()
    for p in (ACTIVE, f"{DIR}/active.json"):
        if os.path.exists(p):
            os.remove(p)
    # mantém gk-ngfw-firewall.service habilitado para recarregar nft.d/*.nft (GeoIP, VPN NAT, DNS) no boot
    run("systemctl", "enable", "gk-ngfw-firewall.service")
    publish()
    print("Gateway desligado: sem roteamento e sem as regras do painel. O acesso ao painel continua protegido pelo UFW.")


def do_boot():
    if os.path.exists(PENDING):                             # reiniciou sem confirmar: vale o último confirmado
        os.remove(PENDING)
    ok = False
    if os.path.exists(ACTIVE):
        text = open(ACTIVE).read()
        try:                                                # contadores continuam de onde estavam
            old = json.load(open(f"{DIR}/counters.json"))
            text = re.sub(r"counter (\w+) \{ packets \d+ bytes \d+ \}", lambda m: "counter %s { packets %d bytes %d }" % ((m[1],) + tuple(old.get(m[1], (0, 0)))), text)
        except (OSError, ValueError):
            pass
        rc, _, err = run("nft", "-f", "-", stdin=PREAMBLE + text)
        gklib.ext_load()
        ok = rc == 0
        if not ok:
            print(err[:300])
    # tabelas independentes (GeoIP, NAT da VPN, desvio do DNS) sempre voltam no boot
    for f in sorted(os.listdir(gklib.EXT)) if os.path.isdir(gklib.EXT) else []:
        if f.endswith(".nft"):
            run("nft", "-f", f"{gklib.EXT}/{f}")
    ufw_routed("ACCEPT" if ok else "DROP")
    forwarding(ok)
    publish()
    print("Regras carregadas e roteamento ligado." if ok else "Sem regras confirmadas: roteamento desligado.")


if __name__ == "__main__":
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    with open(f"{DIR}/lock", "w") as lock:
        urgent = sys.argv[1] in ("rollback", "boot")
        gklib.hold(lock, 60 if urgent else 300, force=urgent)
        {"check": do_check, "apply": do_apply, "confirm": do_confirm, "rollback": do_rollback, "off": do_off, "boot": do_boot}[sys.argv[1]]()
