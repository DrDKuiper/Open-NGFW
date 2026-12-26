#!/usr/bin/env python3
"""CrowdSec no gateway (crowdsec-apply). O motor decide quem banir; o "sync" lê as decisões na API local e preenche uma
lista na NOSSA tabela (ip gk_crowdsec), que barra o que entra pela WAN, para o gateway e para o que passa por ele. O bouncer
do pacote (0.0.25) não serve: só protege o próprio servidor e falha ao gravar listas grandes neste kernel.
O painel grava settings/crowdsec.json, validado aqui.

crowdsec.py apply     configura, testa e liga (ou desliga)
crowdsec.py sync      serviço que mantém a lista no nftables
crowdsec.py status    publica crowdsec.json para o painel (timer de 1 min)"""
import ipaddress, json, os, re, sys, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import STATE, die, run, write

CS = "/etc/crowdsec"
TABLE = f"{CS}/gk-table.nft"
OUT = f"{STATE}/crowdsec.json"
IPLIST = "/run/gk-ngfw-crowdsec-ips.txt"     # tudo o que está bloqueado agora, para o painel responder "este IP está barrado?"
UNITS = ("crowdsec", "gk-ngfw-crowdsec-sync")
KEY = f"{CS}/gk-bouncer.key"
LAPI = "http://127.0.0.1:8080/v1/decisions/stream?startup="
IPS = "crowdsecurity/suricata"
PRIV = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }"

# eve.json e não fast.log: o leitor do fast.log toma o GID (sempre 1) por gravidade, e todo aviso vira "grave"
ACQUIS = """# Gerado por gk-ngfw-fix crowdsec-apply. Não edite: é sobrescrito.
source: journalctl
journalctl_filter:
 - "_SYSTEMD_UNIT=ssh.service"
labels:
  type: syslog
---
filenames:
 - /var/log/suricata/eve.json
labels:
  type: suricata-evelogs
---
filenames:
 - /var/log/gk-firewall/traffic.json
labels:
  type: gk-firewall
"""
PARSER = """# Gerado por gk-ngfw-fix. Conexões novas vindas da WAN, do log do firewall.
onsuccess: next_stage
name: gk/firewall-logs
description: "Log do firewall do gateway (ulogd JSON)"
filter: |
  evt.Parsed.program == 'gk-firewall' && ({ifs})
statics:
  - meta: service
    value: firewall
  - meta: log_type
    value: gk_conn
  - meta: source_ip
    expression: JsonExtract(evt.Parsed.message, "src_ip")
  - parsed: dst_port
    expression: JsonExtract(evt.Parsed.message, "dest_port")
"""
SCENARIO = """# Gerado por gk-ngfw-fix. Só conta porta fechada: um cliente de um sistema de câmeras abre dezenas de
# portas publicadas de uma vez (uma por câmera) e não está varrendo nada.
type: leaky
name: gk/port-scan
description: "Varredura das portas publicadas"
filter: "evt.Meta.log_type == 'gk_conn' && evt.Parsed.message contains '\\"oob.prefix\\": \\"gk:D:default' && evt.Parsed.dst_port != ''"
groupby: evt.Meta.source_ip
distinct: evt.Parsed.dst_port
capacity: 9
leakspeed: 30s
blackhole: 5m
labels:
  service: tcp
  type: scan
  remediation: true
"""
def nets(items, what):
    out = []
    for x in items or []:
        try:
            n = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            die(f"{what}: endereço inválido: {str(x)[:40]}")
        if n.version != 4 or n.prefixlen < 8:
            die(f"{what}: use IPv4, no máximo /8: {n}")
        out.append(n)
    return list(ipaddress.collapse_addresses(out))


def table(ifaces, exc, bans):
    j = lambda l, d: ", ".join(map(str, l)) or d
    ifs = "{ " + ", ".join(json.dumps(i) for i in ifaces) + " }"
    head = f"iifname {ifs} ct direction original ip saddr != {PRIV} ip saddr != @excecoes"
    return f"""table ip gk_crowdsec
delete table ip gk_crowdsec
table ip gk_crowdsec {{
    counter barrados {{ }}
    set crowdsec-blacklists {{
        type ipv4_addr
        flags timeout
    }}
    set faixas {{
        type ipv4_addr
        flags interval
        auto-merge
    }}
    set manual {{
        type ipv4_addr
        flags interval
        elements = {{ {j(bans, "192.0.2.0/32")} }}
    }}
    set excecoes {{
        type ipv4_addr
        flags interval
        elements = {{ {j(exc, "192.0.2.1/32")} }}
    }}
    chain barra {{
        limit rate 50/second burst 100 packets log prefix "gk:D:crowdsec " group 5
        counter name barrados drop
    }}
    chain entrada {{
        type filter hook prerouting priority -141; policy accept;
        {head} ip saddr @manual goto barra
        {head} ip saddr @crowdsec-blacklists goto barra
        {head} ip saddr @faixas goto barra
    }}
}}
"""


def off():
    for u in reversed(UNITS):
        run("systemctl", "disable", "--now", u)
    run("systemctl", "disable", "--now", "gk-ngfw-crowdsec.timer")
    run("nft", "delete", "table", "ip", "gk_crowdsec")


def apply():
    if run("which", "crowdsec")[0]:
        die("O CrowdSec não está instalado (rode gateway/instalar-crowdsec.sh).")
    cfg = gklib.settings("crowdsec")
    if not isinstance(cfg, dict):
        die("Configuração do CrowdSec inválida.")
    if cfg.get("enabled") is not True:
        off()
        status()
        print("CrowdSec desligado: nenhum IP é bloqueado por ele.")
        return
    from firewall import zone_map
    wan = zone_map(gklib.api("/network/interfaces")).get("WAN", [])
    if not wan:
        die("Nenhuma interface está na zona WAN; não há por onde filtrar.")
    exc, bans = nets(cfg.get("except"), "Exceção"), nets(cfg.get("bans"), "Bloqueio manual")
    try:
        hours = min(8760, max(1, int(cfg.get("hours") or 4)))
    except (TypeError, ValueError):
        die("Duração inválida.")
    text = table(wan, exc, bans)
    rc, _, err = run("nft", "-c", "-f", "-", stdin=text)
    if rc:
        die("O nftables recusou a tabela do CrowdSec: " + err.strip()[:150])
    # alerta do IPS só vira bloqueio quando o responsável pede; o alerta continua registrado
    skip = "" if cfg.get("ips") is True else f' && not (Alert.GetScenario() startsWith "{IPS}")'
    old = {}
    shape = lambda x: re.sub(r"(?m)^\s*elements = .*$", "", x)
    active = lambda u: run("systemctl", "is-active", u)[1].strip() == "active"
    loaded = run("nft", "list", "table", "ip", "gk_crowdsec")[0] == 0
    files = {
        TABLE: text, f"{CS}/acquis.yaml": ACQUIS, f"{CS}/scenarios/gk-port-scan.yaml": SCENARIO,
        f"{CS}/parsers/s01-parse/gk-firewall.yaml": PARSER.replace("{ifs}", " || ".join(f"evt.Parsed.message contains '\"oob.in\": \"{i}\"'" for i in wan)),
        f"{CS}/parsers/s02-enrich/gk-whitelist.yaml": "name: gk/whitelist\ndescription: \"Exceções do painel\"\nwhitelist:\n  reason: \"exceção do painel\"\n  cidr:\n" + "".join(f'    - "{n}"\n' for n in exc or ["192.0.2.1/32"]),
        f"{CS}/profiles.yaml": f"name: default_ip_remediation\nfilters:\n - Alert.Remediation == true && Alert.GetScope() == \"Ip\"{skip}\ndecisions:\n - type: ban\n   duration: {hours}h\non_success: break\n",
    }
    for p, t in files.items():
        old[p] = open(p).read() if os.path.exists(p) else None
        write(p, t, 0o644)
    rc, out, err = run("crowdsec", "-c", f"{CS}/config.yaml", "-t", timeout=120)
    if rc:
        for p, t in old.items():
            write(p, t, 0o644) if t is not None else os.remove(p)
        die("O CrowdSec recusou a configuração; a anterior foi mantida. " + (err or out).strip()[-160:])
    run("systemctl", "daemon-reload")
    # só reinicia o que mudou: um bloqueio ou exceção nova entra na tabela viva, sem esvaziar a lista
    same = {p for p, t in files.items() if old[p] == t}
    live = loaded and all(map(active, UNITS)) and old[TABLE] is not None and shape(old[TABLE]) == shape(text)
    if live:
        fill = lambda name, items: [f"flush set ip gk_crowdsec {name}"] + ([f"add element ip gk_crowdsec {name} {{ {', '.join(map(str, items))} }}"] if items else [])
        rc, _, err = run("nft", "-f", "-", stdin="\n".join(fill("manual", bans) + fill("excecoes", exc)) + "\n")
        if rc:
            for p, t in old.items():
                write(p, t, 0o644) if t is not None else (os.path.exists(p) and os.remove(p))
            die("O nftables recusou a mudança: " + err.strip()[:150])
    for u in UNITS:
        run("systemctl", "enable", u)
        if live and (u == UNITS[1] or set(files) - {TABLE} <= same):
            continue
        # a partida pode ser "pulada" sem erro: só vale se o serviço ficou ativo
        if run("systemctl", "restart", u, timeout=120)[0] or run("systemctl", "is-active", u)[1].strip() != "active":
            off()
            die(f"O serviço {u} não subiu; o CrowdSec foi desligado. Veja: journalctl -u {u}")
    for n in exc:                                           # quem virou exceção deixa de estar banido
        run("cscli", "decisions", "delete", "--ip" if n.prefixlen == 32 else "--range", str(n.network_address) if n.prefixlen == 32 else str(n))
    run("systemctl", "enable", "--now", "gk-ngfw-crowdsec.timer")
    if not live:
        time.sleep(12)
    s = status()
    print(f"CrowdSec ativo: {s['blocked']} endereços na lista, {len(bans)} bloqueio(s) manual(is) e {len(exc)} exceção(ões).")


def seconds(text):
    """Duração do Go ("3h59m30.9s", "500ms") em segundos."""
    unit = {"h": 3600, "m": 60, "s": 1, "ms": 0.001, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}
    v = sum(float(n) * unit[u] for n, u in re.findall(r"([0-9.]+)(ms|us|µs|ns|h|m|s)", text or ""))
    return -v if (text or "").startswith("-") else v


def pull(startup):
    key = open(KEY).read().strip()
    q = urllib.request.Request(LAPI + ("true" if startup else "false"), headers={"X-Api-Key": key, "User-Agent": "gk-ngfw-crowdsec/1"})
    d = json.load(urllib.request.urlopen(q, timeout=60))
    def pick(l):
        out = []
        for x in l or []:
            try:
                if x.get("type") != "ban" or x.get("simulated") or x.get("scope", "").lower() not in ("ip", "range"):
                    continue
                val = str(x.get("value") or "")
                if ":" in val:
                    continue
                out.append((ipaddress.ip_network(val, strict=False), seconds(x.get("duration"))))
            except (ValueError, TypeError, AttributeError):
                continue
        return out
    return pick(d.get("new")), pick(d.get("deleted"))


def sync():
    """Carga completa ao iniciar e a cada 6 h; no meio, só as diferenças, a cada 10 s."""
    def nft(lines):
        rc, _, err = run("nft", "-f", "-", stdin="\n".join(lines) + "\n", timeout=120)
        if rc:
            raise RuntimeError(err.strip()[:200])
    if run("nft", "-f", TABLE)[0]:
        die("Não foi possível carregar a tabela do CrowdSec.")
    ranges, full = {}, 0
    while True:
        try:
            now = time.time()
            start = now - full > 21600
            new, gone = pull(start)
            lines = []
            if start:
                lines.append("flush set ip gk_crowdsec crowdsec-blacklists")
                ranges = {}
            for n, _ in gone:
                if n.prefixlen == 32:
                    if not start:
                        lines.append(f"destroy element ip gk_crowdsec crowdsec-blacklists {{ {n.network_address} }}")
                else:
                    ranges.pop(n, None)
            ips = {str(n.network_address): s for n, s in new if n.prefixlen == 32 and s >= 1}
            ranges.update({n: now + s for n, s in new if n.prefixlen < 32 and s >= 1})
            it = list(ips.items())
            for i in range(0, len(it), 1000):
                part = it[i:i + 1000]
                lines += [f"destroy element ip gk_crowdsec crowdsec-blacklists {{ {', '.join(a for a, _ in part)} }}"] if not start else []
                lines.append(f"add element ip gk_crowdsec crowdsec-blacklists {{ {', '.join(f'{a} timeout {int(s)}s' for a, s in part)} }}")
            live = [n for n, e in ranges.items() if e > now]
            if start or len(live) != len(ranges) or any(n.prefixlen < 32 for n, _ in new + gone):
                ranges = {n: ranges[n] for n in live}
                lines.append("flush set ip gk_crowdsec faixas")
                if live:
                    lines.append(f"add element ip gk_crowdsec faixas {{ {', '.join(map(str, ipaddress.collapse_addresses(live)))} }}")
            if lines:
                nft(lines)
            if start:
                full = now
            if start or ips or gone:
                print(f"{'carga completa' if start else 'diferenças'}: {len(ips)} IPs, {len(ranges)} faixas, {len(gone)} removidos", flush=True)
        except Exception as e:
            print(f"falha: {e}", flush=True)
            full = 0                                        # não sabe o que se perdeu: recarrega tudo
            if run("nft", "list", "table", "ip", "gk_crowdsec")[0]:
                run("nft", "-f", TABLE)
        time.sleep(10)


def cs(*args):
    rc, out, _ = run("cscli", *args, "-o", "json", timeout=60)
    try:
        return json.loads(out) or [] if rc == 0 and out.strip() else []
    except ValueError:
        return []


def elements(o):
    """Endereços de um set do nft -j: IP solto, faixa (prefix) ou intervalo (range)."""
    for e in o["set"].get("elem", []):
        e = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
        if isinstance(e, str):
            yield e
        elif "prefix" in e:
            yield f"{e['prefix']['addr']}/{e['prefix']['len']}"
        elif "range" in e:
            yield from map(str, ipaddress.summarize_address_range(*map(ipaddress.ip_address, e["range"])))


def status():
    on, sync_on = (run("systemctl", "is-active", u)[1].strip() == "active" for u in UNITS)
    s = {"installed": run("which", "crowdsec")[0] == 0, "running": on, "bouncer": sync_on,
         "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "blocked": 0, "dropped": [0, 0], "alerts": []}
    ips = []
    rc, txt, _ = run("nft", "-j", "list", "table", "ip", "gk_crowdsec")
    for o in json.loads(txt)["nftables"] if rc == 0 else []:
        if o.get("set", {}).get("name") in ("crowdsec-blacklists", "faixas"):
            ips += elements(o)
        if "counter" in o:
            s["dropped"] = [o["counter"]["packets"], o["counter"]["bytes"]]
    s["blocked"] = len(ips)
    write(IPLIST, "\n".join(ips), 0o640, "ngfw")
    if on:
        for a in cs("alerts", "list", "-l", "200"):
            src = a.get("source") or {}
            if (src.get("scope") or "").lower() not in ("ip", "range"):
                continue                                    # atualizações da lista mundial não são ataques
            left = [seconds(d.get("duration")) for d in a.get("decisions") or [] if not d.get("simulated")]
            # ban = segundos que faltam; 0 = já foi bloqueado e saiu; null = só alerta
            s["alerts"].append({"at": a.get("created_at"), "scenario": a.get("scenario"), "ip": src.get("value"), "events": a.get("events_count"), "ban": max(0, int(max(left))) if left else None})
    write(OUT, json.dumps(s), 0o640, "ngfw")
    return s


if __name__ == "__main__":
    {"status": status, "sync": sync, "apply": apply}[sys.argv[1]]()
