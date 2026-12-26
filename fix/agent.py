#!/usr/bin/env python3
"""gk-ngfw-agent: serviço root que publica números para o painel e mantém rotas e links como aplicados.

Só lê configuração já validada e aplicada (routing/active.json, root). A cada 5 s grava /run/gk-ngfw/stats.json.
"""
import fcntl, json, os, signal, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import STATE, run, write

OUT = "/run/gk-ngfw/stats.json"
ROUTES = f"{STATE}/routing/active.json"
PROTO = "201"                                              # marca as rotas que são nossas
health = {}                                                # gateway -> {ok, fails, rtt, loss, since}
last_saved = 0
current = {"text": None}


def counters():
    out = {}
    for fam, t in (("inet", "open_ngfw"), ("ip", "open_ngfw_nat")):
        rc, txt, _ = run("nft", "-j", "list", "counters", "table", fam, t)
        if rc == 0 and txt:
            for o in json.loads(txt)["nftables"]:
                if "counter" in o:
                    out[o["counter"]["name"]] = [o["counter"]["packets"], o["counter"]["bytes"]]
    return out


def sla_cfg():
    try:
        c = gklib.settings("sdwan")
        if isinstance(c, dict) and c.get("enabled") is True:
            return {
                "enabled": True,
                "max_rtt_ms": float(c.get("max_rtt_ms") or 150),
                "max_jitter_ms": float(c.get("max_jitter_ms") or 40),
                "max_loss_pct": float(c.get("max_loss_pct") or 10),
            }
    except Exception:
        pass
    return {"enabled": False, "max_rtt_ms": 150.0, "max_jitter_ms": 40.0, "max_loss_pct": 10.0}


def probe(g, sla=None):
    """Quatro pings pela própria placa, medindo perda, RTT (avg) e jitter (mdev). Duas rodadas ruins derrubam; duas boas devolvem."""
    target = g.get("monitor") or g["gateway"]
    rc, txt, _ = run("ping", "-n", "-q", "-c", "4", "-i", "0.25", "-W", "1", "-I", g["dev"], target, timeout=8)
    loss = next((float(w[:-1]) for w in txt.split() if w.endswith("%")), 100.0)
    rtt, jitter = None, None
    if "min/avg" in txt:
        stats = txt.rsplit("= ", 1)[-1].split()[0].split("/")
        if len(stats) >= 2:
            rtt = float(stats[1])
        if len(stats) >= 4:
            jitter = float(stats[3])
    h = health.setdefault(g["name"], {"ok": True, "sla_ok": True, "degraded": False, "bad": 0, "good": 0, "since": time.time()})
    h["loss"], h["rtt"], h["jitter"] = loss, rtt, jitter
    if loss >= 60:
        h["bad"], h["good"] = h["bad"] + 1, 0
    else:
        h["good"], h["bad"] = h["good"] + 1, 0
    if h["ok"] and h["bad"] >= 2 or not h["ok"] and h["good"] >= 2:
        h["ok"], h["since"] = not h["ok"], time.time()
        print(f"link {g['name']}: {'voltou' if h['ok'] else 'caiu'} (perda {loss:.0f}%)", flush=True)
    # avaliação SD-WAN SLA (não derruba o link se for o único, apenas cede prioridade)
    sla = sla or sla_cfg()
    if sla.get("enabled") and h["ok"]:
        viol = (
            loss > sla["max_loss_pct"]
            or (rtt is not None and rtt > sla["max_rtt_ms"])
            or (jitter is not None and jitter > sla["max_jitter_ms"])
        )
        h["sla_ok"] = not viol
        h["degraded"] = viol
    else:
        h["sla_ok"] = True
        h["degraded"] = False


def reconcile():
    os.makedirs(f"{STATE}/routing", mode=0o755, exist_ok=True)
    with open(f"{STATE}/routing/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _reconcile()


def _reconcile():
    try:
        cfg = json.load(open(ROUTES))
    except (OSError, ValueError):
        return
    want = {}
    for r in cfg.get("routes", []):
        want[(r["to"], str(r["metric"]))] = ["via", r["via"]] + (["dev", r["dev"]] if r.get("dev") else [])
    gws = cfg.get("gateways", [])
    for g in gws:
        if g.get("monitor") and g["monitor"] != g["gateway"]:   # o monitor sai sempre pelo próprio link
            want[(g["monitor"] + "/32", "50")] = ["via", g["gateway"], "dev", g["dev"]]
    up_all = [g for g in gws if health.get(g["name"], {}).get("ok", True)]
    up_sla = [g for g in up_all if health.get(g["name"], {}).get("sla_ok", True)]
    up = up_sla or up_all or gws
    if up:
        best = min(up, key=lambda g: (g["priority"], g["name"]))
        same = [g for g in up if g["priority"] == best["priority"]]
        want[("default", "100")] = ["via", best["gateway"], "dev", best["dev"]] if len(same) == 1 else \
            [x for g in same for x in ("nexthop", "via", g["gateway"], "dev", g["dev"], "weight", str(g["weight"]))]
    have = {}
    for r in json.loads(run("ip", "-j", "route", "show", "proto", PROTO)[1] or "[]"):
        dst = r["dst"] if r["dst"] == "default" or "/" in r["dst"] else r["dst"] + "/32"
        have[(dst, str(r.get("metric", 0)))] = r
    for k in have:
        if k not in want:
            run("ip", "route", "del", k[0], "metric", k[1], "proto", PROTO)
    for (dst, metric), how in want.items():
        h = have.get((dst, metric))
        if h and "nexthop" not in how and h.get("gateway") == how[1] and (len(how) < 4 or h.get("dev") == how[3]):
            continue
        if h and "nexthop" in how:
            have_nh = sorted((nh.get("gateway", ""), nh.get("dev", ""), int(nh.get("weight", 1))) for nh in h.get("nexthops", []))
            want_nh = []
            i = 0
            while i < len(how):
                if how[i] == "nexthop":
                    want_nh.append((how[i + 2], how[i + 4], int(how[i + 6])))
                    i += 7
                else:
                    i += 1
            if have_nh == sorted(want_nh):
                continue
        rc, _, err = run("ip", "route", "replace", dst, "proto", PROTO, "metric", metric, *how)
        if rc:
            print(f"rota {dst}: {err.strip()}", flush=True)


def vpn():
    out = {}
    rc, txt, _ = run("wg", "show", "all", "dump")
    if rc == 0:
        for l in txt.splitlines():
            p = l.split("\t")
            if len(p) == 9:                                 # nunca publica a linha da interface, que tem a chave privada
                out[p[1]] = {"dev": p[0], "endpoint": None if p[3] == "(none)" else p[3], "handshake": int(p[5]), "rx": int(p[6]), "tx": int(p[7])}
    ovpn = []
    try:
        for l in open("/run/openvpn-server/status-gk.log"):
            p = l.rstrip("\n").split(",")
            if p[0] == "CLIENT_LIST":
                ovpn.append({"name": p[1], "endpoint": p[2], "ip": p[3], "rx": int(p[5]), "tx": int(p[6]), "since": int(p[8])})
    except (OSError, ValueError, IndexError):
        pass
    ts = None
    if os.path.exists("/run/tailscale/tailscaled.sock"):
        rc, txt, _ = run("tailscale", "status", "--json", timeout=5)
        try:
            d = json.loads(txt)
            me = d.get("Self") or {}
            ts = {"state": d.get("BackendState"), "auth_url": d.get("AuthURL") or None, "ips": d.get("TailscaleIPs") or [], "name": me.get("DNSName", "").rstrip("."),
                  "routes_ok": me.get("PrimaryRoutes") or [], "peers": [{"name": p.get("DNSName", "").split(".")[0], "ip": (p.get("TailscaleIPs") or [""])[0], "online": p.get("Online"), "os": p.get("OS"), "rx": p.get("RxBytes"), "tx": p.get("TxBytes")} for p in (d.get("Peer") or {}).values()][:300]}
        except ValueError:
            pass
    return {"wireguard": out, "openvpn": ovpn, "tailscale": ts}


def units():
    names = ["suricata", "unbound", "squid", "c-icap", "clamav-daemon", "clamav-freshclam", "openvpn-server@gk", "wg-quick@gk-wg0", "tailscaled", "kea-dhcp4-server", "ulogd2"]
    txt = run("systemctl", "is-active", *names)[1].split()
    return dict(zip(names, txt))


def _fmt_val(v):
    if isinstance(v, dict):
        if "set" in v:
            return ", ".join(_fmt_val(x) for x in v["set"])
        if "prefix" in v:
            return f"{v['prefix'].get('addr', '')}/{v['prefix'].get('len', '')}"
    return str(v)


def ext_rules():
    """Lê as regras automáticas de serviços (VPN, DNS, IPFIX, Espelho) direto do nftables."""
    out = []
    targets = (
        ("inet", "open_ngfw", "gk_ext_in", "input"),
        ("inet", "open_ngfw", "gk_ext_fwd", "forward"),
        ("ip", "gk_vpn", "post", "nat"),
    )
    for fam, table, chain, kind in targets:
        rc, txt, _ = run("nft", "-j", "list", "chain", fam, table, chain)
        if rc != 0 or not txt:
            continue
        try:
            items = json.loads(txt).get("nftables", [])
        except ValueError:
            continue
        for o in items:
            rule = o.get("rule")
            if not rule:
                continue
            in_if, out_if, src, dst, proto, dport, icmp = "", "", "", "", "", "", ""
            action, prefix, pkts, nbytes = "allow", "", 0, 0
            for e in rule.get("expr", []):
                if "match" in e:
                    m = e["match"]
                    left, right = m.get("left", {}), m.get("right", "")
                    rv = _fmt_val(right)
                    if "meta" in left:
                        k = left["meta"].get("key")
                        if k == "iifname":
                            in_if = rv
                        elif k == "oifname":
                            out_if = rv
                        elif k == "l4proto":
                            proto = rv.upper()
                    elif "payload" in left:
                        pl = left["payload"]
                        p, f = pl.get("protocol", ""), pl.get("field", "")
                        if p == "ip" and f == "saddr":
                            src = rv
                        elif p == "ip" and f == "daddr":
                            dst = rv
                        elif f == "dport":
                            if p in ("tcp", "udp"):
                                proto = p.upper()
                            dport = rv
                        elif p == "icmp" and f == "type":
                            icmp = rv
                            if not proto:
                                proto = "ICMP"
                elif "log" in e:
                    prefix = str(e["log"].get("prefix", ""))
                elif "counter" in e:
                    pkts = int(e["counter"].get("packets", 0) or 0)
                    nbytes = int(e["counter"].get("bytes", 0) or 0)
                elif "accept" in e:
                    action = "allow"
                elif "drop" in e or "reject" in e:
                    action = "deny"
                elif "masquerade" in e:
                    action = "nat"
            svc = f"{proto} {dport}".strip() if dport else (f"ICMP ({icmp})" if icmp else (proto or "Qualquer"))
            if kind == "nat" and table == "gk_vpn":
                source, label = "vpn", "VPN WireGuard/SSL · Masquerade"
            elif "vpn" in prefix or any(x in (in_if + out_if) for x in ("gk-wg", "gk-ovpn", "tailscale")) or dport in ("51821", "41641"):
                source = "vpn"
                if dport == "53":
                    label = "VPN · Consulta DNS local"
                elif dport == "853":
                    label = "Anti-DoT (porta 853)"
                elif icmp:
                    label = "VPN · Ping (ICMP)"
                elif kind == "forward":
                    label = "VPN · Acesso à rede"
                else:
                    label = f"VPN · Entrada do túnel ({svc})"
            elif dport == "853":
                source, label = "dns", "Anti-DoT (porta 853)"
            elif dport == "53":
                source, label = "dns", "DNS local (Unbound)"
            elif dport == "4739":
                source, label = "fluxos", "Coletor IPFIX (borda)"
            elif dport == "37008":
                source, label = "espelho", "Espelho TZSP (Suricata)"
            else:
                source, label = "system", f"Sistema ({svc})"
            out.append({
                "source": source,
                "chain": kind,
                "action": action,
                "label": label,
                "in_if": in_if or "Qualquer",
                "out_if": out_if or ("Gateway" if kind == "input" else "Qualquer"),
                "src": src or "Qualquer",
                "dst": dst or ("Gateway" if kind == "input" else "Qualquer"),
                "service": "Masquerade" if kind == "nat" else svc,
                "packets": pkts,
                "bytes": nbytes,
            })
    return out


def tick(n):
    global last_saved
    c = counters()
    write(OUT, json.dumps({"at": time.time(), "counters": c, "ext_rules": ext_rules(), "links": health, "vpn": vpn(), "units": units()}), 0o640, "ngfw")
    if c and time.time() - last_saved > 60 and os.path.isdir(f"{STATE}/firewall"):
        write(f"{STATE}/firewall/counters.json", json.dumps(c))
        last_saved = time.time()
    if n % 2 == 0:
        try:
            gws = json.load(open(ROUTES)).get("gateways", [])
        except (OSError, ValueError):
            gws = []
        sla = sla_cfg()
        for g in gws:
            probe(g, sla)
        for k in list(health):
            if k not in {g["name"] for g in gws}:
                del health[k]
        reconcile()
        if os.path.exists(f"{STATE}/qos-applied.json"):
            run("python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "qos.py"), "status")


if __name__ == "__main__":
    if sys.argv[1:] == ["reconcile"]:
        reconcile()
        sys.exit()
    os.makedirs("/run/gk-ngfw", mode=0o755, exist_ok=True)
    n = 0
    while True:
        try:
            tick(n)
        except Exception as e:                              # um erro de leitura não derruba o serviço
            print(f"erro: {e!r}", flush=True)
        n += 1
        time.sleep(5)
