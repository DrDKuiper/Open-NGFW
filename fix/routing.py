#!/usr/bin/env python3
"""Valida e aplica rotas estáticas e links (route-apply). Quem mantém as rotas no kernel é o gk-ngfw-agent."""
import ipaddress, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import STATE, api, die, run, write


def onlink(ip, nets):
    return next((d for d, n in nets if ip in n.network and ip != n.ip), None)


def main():
    nets = gklib.connected()
    names = {d for d, _ in nets}
    dev, _ = gklib.mgmt()
    lan = [n.network for d, n in nets if d == dev]
    routes, gws = [], []
    for r in api("/network/routes"):
        if r.get("source") != "configured":
            continue
        if r.get("enabled") is False:
            continue
        dst, via = str(r["destination"]).strip(), str(r["gateway"]).strip()
        try:
            net, gw = ipaddress.ip_network("0.0.0.0/0" if dst in ("default", "any") else dst, strict=False), ipaddress.ip_address(via)
        except ValueError:
            die(f"Rota {dst}: endereço inválido.")
        if net.version != 4 or gw.version != 4:
            die(f"Rota {dst}: só IPv4 por enquanto.")
        if net.prefixlen == 0:
            die("A rota padrão é definida na interface WAN ou em Gateways, não aqui.")
        d = onlink(gw, nets)
        if not d:
            die(f"Rota {net}: o gateway {gw} não está em nenhuma rede ligada ao gateway.")
        want = (r.get("interface") or "").strip(" -")
        if want and want != d:
            die(f"Rota {net}: {gw} é alcançado por {d}, não por {want}.")
        # desviar parte da rede de gerência cortaria o acesso ao painel
        bad = next((n for n in lan if net.subnet_of(n)), None)
        if bad:
            die(f"Rota {net}: faz parte da rede de gerência {bad}; desviar cortaria o acesso ao painel.")
        routes.append({"to": str(net), "via": str(gw), "dev": d, "metric": int(r.get("metric") or 100)})
    seen_monitors = set()
    for g in api("/network/gateways-config"):
        if g.get("disabled"):
            continue
        try:
            gw = ipaddress.ip_address(str(g["gateway_ip"]).strip())
            mon = ipaddress.ip_address(str(g["monitor_ip"]).strip()) if g.get("monitor_ip") else None
        except ValueError:
            die(f"Gateway {g.get('name')}: endereço inválido.")
        if gw.version != 4 or (mon is not None and mon.version != 4):
            die(f"Gateway {g.get('name')}: apenas endereços IPv4 são suportados.")
        d = str(g["interface_name"]).strip()
        if d not in names or onlink(gw, nets) != d:
            die(f"Gateway {g['name']}: {gw} não está na rede da interface {d}.")
        if mon is not None and mon != gw:
            if any(mon in n.network for _, n in nets):
                die(f"Gateway {g['name']}: o monitor {mon} pertence a uma rede conectada/gerência.")
            if str(mon) in seen_monitors:
                die(f"Gateway {g['name']}: o monitor {mon} já está em uso por outro gateway.")
            seen_monitors.add(str(mon))
        gws.append({"name": g["name"], "gateway": str(gw), "dev": d, "monitor": str(mon) if mon else None, "priority": int(g.get("priority") or 1), "weight": min(256, max(1, int(g.get("weight") or 1)))})
    old = f"{STATE}/routing/active.json"
    before = open(old).read() if os.path.exists(old) else None
    write(old, json.dumps({"routes": routes, "gateways": gws}))
    rc, out, err = run("python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.py"), "reconcile")
    if "rota " in out or rc:
        if before is None:
            os.remove(old)
        else:
            write(old, before)
        run("python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.py"), "reconcile")
        die("O sistema recusou; as rotas anteriores continuam. " + (out or err).strip()[:200])
    print(f"Roteamento aplicado: {len(routes)} rota(s) estática(s) e {len(gws)} link(s) monitorado(s).")


main()
