#!/usr/bin/env python3
"""Bloqueio por país (geo-apply). Tabela própria (inet gk_geo), independente das regras do painel, antes do NAT.

Entrada: conexão nova que chega pelas placas da zona WAN com origem pública. Saída (só no modo bloqueio): conexão nova para
um país bloqueado. Redes privadas, exceções e conexões já abertas nunca são barradas. A base é a DB-IP Lite local."""
import ipaddress, json, os, re, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import EXT, STATE, die, run, write

DB = os.environ.get("GK_GEOIP_DIR", "/var/lib/gk-ngfw-geoip") + "/dbip-country-lite.mmdb"
FILE = f"{EXT}/geo.nft"
PRIV = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }"
EMPTY = "table inet gk_geo\ndelete table inet gk_geo\n"


class Mmdb:
    """Leitor mínimo do formato MaxMind DB: só o que é preciso para percorrer os blocos IPv4 com o país de cada um."""
    def __init__(self, path):
        with open(path, "rb") as f:
            self.b = f.read()
        mark = self.b.rindex(b"\xab\xcd\xefMaxMind.com") + 14
        self.base = mark
        meta = self.value(mark)[0]
        self.nodes, self.bits, self.v = meta["node_count"], meta["record_size"], meta["ip_version"]
        self.base = self.nodes * self.bits // 4 + 16
        self.seen = {}

    def value(self, o):
        c = self.b[o]; o += 1; k = c >> 5
        if k == 1:
            n = (c >> 3) & 3
            extra = int.from_bytes(self.b[o:o + n + 1], "big")
            p = extra if n == 3 else ((c & 7) << (8 * (n + 1))) + extra + (0, 2048, 526336)[n]
            return self.value(self.base + p)[0], o + n + 1
        if k == 0:
            k = self.b[o] + 7; o += 1
        n = c & 31
        if n >= 29 :
            w = n - 28; n = (29, 285, 65821)[w - 1] + int.from_bytes(self.b[o:o + w], "big"); o += w
        if k == 7:
            d = {}
            for _ in range(n):
                key, o = self.value(o); d[key], o = self.value(o)
            return d, o
        if k == 11:
            a = []
            for _ in range(n):
                x, o = self.value(o); a.append(x)
            return a, o
        if k == 14:
            return bool(n), o
        raw = self.b[o:o + n]
        return (raw.decode("utf-8", "replace") if k == 2 else struct.unpack(">d", raw)[0] if k == 3 else struct.unpack(">f", raw)[0] if k == 15 else int.from_bytes(raw, "big") if k in (5, 6, 9, 10) else raw), o + n

    def rec(self, node, side):
        w = self.bits // 4; o = node * w; b = self.b
        if self.bits == 24:
            return int.from_bytes(b[o + 3 * side:o + 3 * side + 3], "big")
        if self.bits == 28:
            return ((b[o + 3] >> 4) << 24 | int.from_bytes(b[o:o + 3], "big")) if side == 0 else ((b[o + 3] & 15) << 24 | int.from_bytes(b[o + 4:o + 7], "big"))
        return int.from_bytes(b[o + 4 * side:o + 4 * side + 4], "big")

    def country(self, ptr):
        if ptr not in self.seen:
            d = self.value(self.base + ptr - self.nodes - 16)[0]
            self.seen[ptr] = (d.get("country") or {}).get("iso_code") if isinstance(d, dict) else None
        return self.seen[ptr]

    def blocks(self):
        node = 0
        if self.v == 6:                                     # o IPv4 fica sob ::/96
            for _ in range(96):
                node = self.rec(node, 0)
                if node >= self.nodes:
                    return
        stack = [(node, 0, 0)]
        while stack:
            n, ip, depth = stack.pop()
            if n < self.nodes:
                stack.append((self.rec(n, 1), ip | 1 << (31 - depth), depth + 1))
                stack.append((self.rec(n, 0), ip, depth + 1))
            elif n > self.nodes:
                yield ip, ip + (1 << (32 - depth)) - 1, self.country(n)


def ranges(want):
    out, known = [], set()
    for a, b, cc in Mmdb(DB).blocks():
        if cc:
            known.add(cc)
        if cc in want:
            if out and out[-1][1] == a - 1:
                out[-1][1] = b
            else:
                out.append([a, b])
    missing = sorted(want - known)
    if missing:
        die("País fora da base GeoIP: " + ", ".join(missing))
    return out


def wan_ifaces():
    from firewall import zone_map
    return zone_map(gklib.api("/network/interfaces")).get("WAN", [])


def build(cfg):
    mode, want = cfg.get("mode"), {str(c) for c in cfg.get("countries") or []}
    if mode not in ("block", "allow") or not want or any(not re.fullmatch(r"[A-Z]{2}", c) for c in want):
        die("Escolha ao menos um país.")
    exc = []
    for x in cfg.get("except") or []:
        try:
            n = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            die(f"Exceção inválida: {str(x)[:40]}")
        if n.version != 4 or n.prefixlen < 8:
            die(f"Exceção inválida (use IPv4, no máximo /8): {n}")
        exc.append(n)
    wan = wan_ifaces()
    if not wan:
        die("Nenhuma interface está na zona WAN; não há por onde filtrar.")
    rs = ranges(want)
    f = lambda n: str(ipaddress.ip_address(n))
    elems = ", ".join(f(a) if a == b else f"{f(a)}-{f(b)}" for a, b in rs)
    exs = ", ".join(map(str, ipaddress.collapse_addresses(exc))) or "192.0.2.0/32"
    ifs = "{ " + ", ".join(json.dumps(i) for i in wan) + " }"
    sink = lambda name, verdict: f"    chain {name} {{\n        limit rate 50/second burst 100 packets log prefix \"gk:D:geo \" group 5\n        counter {verdict}\n    }}\n"
    text = EMPTY + "table inet gk_geo {\n"
    text += f"    set paises {{\n        type ipv4_addr\n        flags interval\n        elements = {{ {elems} }}\n    }}\n"
    text += f"    set excecoes {{\n        type ipv4_addr\n        flags interval\n        elements = {{ {exs} }}\n    }}\n"
    text += sink("barra", "drop")
    text += "    chain entrada {\n        type filter hook prerouting priority -140; policy accept;\n        meta nfproto != ipv4 accept\n        ct state != new accept\n"
    text += f"        iifname {ifs} ip saddr != {PRIV} ip saddr != @excecoes ip saddr {'@paises' if mode == 'block' else '!= @paises'} goto barra\n"
    out = mode == "block" and cfg.get("out") is True
    if out:
        text += "        ip daddr != @excecoes ip daddr @paises goto barra\n"
    text += "    }\n"
    if out:                                                 # proxy e serviços do próprio gateway
        text += "    chain saida {\n        type filter hook output priority -140; policy accept;\n        ct state new ip daddr != @excecoes ip daddr @paises goto barra\n    }\n"
    return text + "}\n", {"enabled": True, "mode": mode, "countries": sorted(want), "out": out, "except": sorted(map(str, exc)), "ranges": len(rs), "ifaces": wan}


def main(refresh=False):
    cfg = gklib.settings("geo")
    if refresh and not os.path.exists(FILE):
        return
    if refresh:                                             # base nova: refaz com o que está em uso, não com o que está em edição
        cfg = json.load(open(f"{STATE}/geo.json"))
    on = cfg.get("enabled") is True
    text, info = build(cfg) if on else (EMPTY, {"enabled": False})
    rc, _, err = run("nft", "-c", "-f", "-", stdin=text)
    if not rc:
        rc, _, err = run("nft", "-f", "-", stdin=text)
    if rc:
        die("O nftables recusou o bloqueio por país; o anterior continua valendo. " + err.strip()[:150])
    if on:
        write(FILE, text)
    elif os.path.exists(FILE):
        os.remove(FILE)
    info["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write(f"{STATE}/geo.json", json.dumps(info), 0o640, "ngfw")
    print("Bloqueio por país desligado." if not on else ("Bloqueando" if info["mode"] == "block" else "Liberando só") + f" {len(info['countries'])} país(es) na entrada" + (" e na saída" if info["out"] else "") + f" ({info['ranges']} faixas de IP).")


if __name__ == "__main__":
    main("refresh" in sys.argv)
