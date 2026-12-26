#!/usr/bin/env python3
"""Onde o Suricata inspeciona. A tela de IPS guarda zonas e/ou placas; aqui elas viram as placas reais.

ids.py stage <dir>   completa os arquivos do motor (chamado por gk-ngfw-engines): lista af-packet no overlay e a linha de
                     partida do systemd, montada aqui para nunca vir pronta do usuário do painel
ids.py publish       grava o que ficou em uso em ids.json, para o painel
ids.py present       (antes de o Suricata subir) copia o overlay para /run sem as placas que não existem agora: com uma placa
                     ausente, como a da VPN desligada, o Suricata não sobe em nenhuma
ids.py refresh       (depois da VPN) reinicia o Suricata só se uma placa escolhida apareceu e ele não a está vendo
No modo IPS o tráfego chega por fila do nftables, e quem separa as placas é o firewall.py (cadeia gk_ips)."""
import json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib

ETC, RUN = "/etc/suricata/open-ngfw.yaml", "/run/gk-suricata.yaml"
UNIT = """[Unit]
After=wg-quick@gk-wg0.service openvpn-server@gk.service
[Service]
ExecStartPre=/usr/bin/python3 -I /usr/local/lib/gk-ngfw-fix/ids.py present
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --include /run/gk-suricata.yaml {} --pidfile /run/suricata.pid
"""


def resolve(specs, zones, nics):
    """Zonas e placas -> placas existentes, sem repetir. Zona vazia ou placa que sumiu não derruba o motor."""
    out = set()
    for s in specs:
        out |= {s} if s in nics else set(zones.get(s, [])) & set(nics)
    return sorted(out)


def scope(regs=None):
    from firewall import zone_map
    s = gklib.api("/ips/overview")["settings"]
    nics = [n for n in os.listdir("/sys/class/net") if n != "lo" and re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", n)]
    specs = [str(x) for x in s.get("monitored_interfaces") or []]
    return s, specs, resolve(specs, zone_map(regs or gklib.api("/network/interfaces")), nics)


def stage(folder):
    import yaml
    s, specs, ifaces = scope()
    if not ifaces:
        gklib.die("Escolha em IPS / IDS ao menos uma zona ou interface que exista para inspecionar.")
    if s.get("mode") == "ips":
        qnum = int(s.get("queue_num") or 0)
        if not 0 <= qnum <= 65535:
            gklib.die("Número de fila NFQUEUE inválido (0–65535).")
        arg = f"-q {qnum}"
    else:
        arg = "--af-packet"
        path = f"{folder}/open-ngfw.yaml"
        with open(path) as f:
            text = f.read()
        doc = yaml.safe_load(text)
        threads = max(1, (os.cpu_count() or 1) // len(ifaces))      # as placas dividem os núcleos
        doc["af-packet"] = [{"interface": n, "threads": threads, "cluster-id": 99 - i, "cluster-type": "cluster_flow", "defrag": True} for i, n in enumerate(ifaces)]
        header = text[:text.index("vars:")] if "vars:" in text else "%YAML 1.1\n---\n"
        with open(path, "w") as f:
            f.write(header + yaml.safe_dump(doc, default_flow_style=False, sort_keys=False))
    with open(f"{folder}/suricata-dropin.conf", "w") as f:
        f.write(UNIT.format(arg))
    print("inspeção em: " + ", ".join(ifaces))


def af(path):
    import yaml
    with open(path) as f:
        doc = yaml.safe_load(f) or {}
    return doc, [x["interface"] for x in doc.get("af-packet") or []]


def present():
    import yaml
    doc, want = af(ETC)
    have = [n for n in want if os.path.exists(f"/sys/class/net/{n}")]
    if have and have != want:       # sem nenhuma, fica como está: o erro do Suricata explica melhor
        doc["af-packet"] = [x for x in doc["af-packet"] if x["interface"] in have]
        print("sem inspeção, placa ausente: " + ", ".join(sorted(set(want) - set(have))))
    tmp = RUN + ".tmp"
    with open(tmp, "w") as f:
        f.write("%YAML 1.1\n---\n" + yaml.safe_dump(doc, default_flow_style=False, sort_keys=False))
    os.replace(tmp, RUN)


def refresh():
    if not (os.path.exists(ETC) and os.path.exists(RUN)) or gklib.run("systemctl", "is-active", "suricata")[1].strip() != "active":
        return
    seen = af(RUN)[1]
    back = [n for n in af(ETC)[1] if n not in seen and os.path.exists(f"/sys/class/net/{n}")]
    if back:
        gklib.run("systemctl", "--no-block", "restart", "suricata")
        print("Suricata reiniciado para inspecionar: " + ", ".join(back))


def publish():
    s, specs, ifaces = scope()
    gklib.write(f"{gklib.STATE}/ids.json", json.dumps({"mode": s.get("mode"), "specs": specs, "ifaces": ifaces, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}), 0o640, "ngfw")
    print(", ".join(ifaces))


if __name__ == "__main__":
    stage(sys.argv[2]) if sys.argv[1] == "stage" else {"publish": publish, "present": present, "refresh": refresh}[sys.argv[1]]()
