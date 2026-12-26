#!/usr/bin/env python3
"""Consolida os logs por dia para a tela de Relatórios (gk-ngfw-report, a cada 5 min, usuário ngfw, só leitura dos logs).

Guarda posição por arquivo e aguenta a rotação com copytruncate: ao ver o arquivo encolher, termina o que faltava na cópia
anterior. Os dias seguem o horário de Brasília. Mantém 400 dias.
"""
import collections, datetime, gzip, json, os, re, zlib, zoneinfo

OUT = os.environ.get("GK_REPORT_DIR", "/var/lib/gk-ngfw-reports")
TZ = zoneinfo.ZoneInfo("America/Sao_Paulo")
KEEP, TOP = 400, 3000
PRIV = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")
FAST = re.compile(r"^(\d\d)/(\d\d)/(\d{4})-(\d\d):(\d\d):(\d\d)\S*\s+(.*?)\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\].*?\[Priority: (\d+)\](?: \{\S+\} (\S+) ->)?")
days = {}


def day(ts):
    d = datetime.datetime.fromtimestamp(ts, TZ)
    k = d.strftime("%Y-%m-%d")
    if k not in days:
        try:
            v = json.load(open(f"{OUT}/{k}.json"))
        except (OSError, ValueError):
            v = {}
        for f in ("hosts", "sites", "blocked", "dst", "ports", "rules", "threats", "ips"):
            v.setdefault(f, {})
        v.setdefault("hours", [[0, 0, 0, 0] for _ in range(24)])      # permitidas, negadas, sites abertos, bytes do proxy
        v.setdefault("virus", [])
        v.setdefault("auth", {"ok": 0, "fail": 0})
        days[k] = v
    return days[k], d.hour


def host(v, ip):
    return v["hosts"].setdefault(ip, {"c": 0, "d": 0, "w": 0, "b": 0, "x": 0})     # conexões, negadas, sites, bytes, bloqueios


def inc(m, k, n=1):
    m[k] = m.get(k, 0) + n


def firewall(l):
    e = json.loads(l)
    m = re.match(r"gk:([ADN]):(\S+)", e.get("oob.prefix", ""))
    if not m or m[2] in ("gateway", "proxy") or e.get("src_ip", "").startswith("127."):
        return
    v, h = day(e["oob.time.sec"])
    denied, src = m[1] == "D", e.get("src_ip", "")
    x = host(v, src)
    x["d" if denied else "c"] += 1
    v["hours"][h][1 if denied else 0] += 1
    if m[2].startswith("threat_") or m[2] in ("dos", "geo", "crowdsec"):
        inc(v["threats"], m[2])
    else:
        inc(v["rules"], f"{m[2]}|{'D' if denied else 'A'}")
    if not denied:
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(e.get("ip.protocol"), str(e.get("ip.protocol")))
        inc(v["ports"], f"{proto}/{e['dest_port']}" if e.get("dest_port") else proto)
        if not PRIV.match(e.get("dest_ip", "")):
            inc(v["dst"], e.get("dest_ip", ""))


def squid(l):
    p = l.split(" ")
    if len(p) < 7:
        return
    v, h = day(float(p[0]))
    src = p[1].replace("::ffff:", "")
    if src.startswith("127.") or src == "::1":
        return                                              # o servidor consigo mesmo
    m = re.match(r"(?:[a-z]+://)?(\[[^\]]+\]|[^:/]+)", p[6], re.I)
    site = (m[1] if m else p[6]).lower()[:200]
    n = int(p[4]) if p[4].isdigit() else 0
    x = host(v, src)
    threat = re.search(r"Threat=([^;%]+)", p[8]) if len(p) > 8 else None
    if threat:
        v["virus"] = (v["virus"] + [[int(float(p[0])), src, p[6][:200], threat[1]]])[-500:]
        inc(v["threats"], "virus")
        x["x"] += 1
    elif "DENIED" in p[2]:
        inc(v["blocked"], site)
        x["x"] += 1
    else:
        if p[5] != "CONNECT":                               # os túneis são contados na abertura, pelo Suricata
            inc(v["sites"], site)
            x["w"] += 1
            v["hours"][h][2] += 1
        x["b"] += n
        v["hours"][h][3] += n


def eve(l):
    if '"event_type":"http"' not in l and '"event_type":"tls"' not in l:
        return
    e = json.loads(l)
    src, dst, proxy = e.get("src_ip", ""), e.get("dest_ip", ""), e.get("dest_port") == 3128
    if not PRIV.match(src) or (PRIV.match(dst) and not proxy):
        return
    if e["event_type"] == "http":
        q = e.get("http", {})
        if proxy and q.get("http_method") != "CONNECT":
            return
        site = q.get("hostname")
    else:
        site = None if proxy else e.get("tls", {}).get("sni")
    if site:
        v, h = day(datetime.datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp())
        inc(v["sites"], site.lower()[:200])
        host(v, src)["w"] += 1
        v["hours"][h][2] += 1


def fast(l):
    m = FAST.match(l)
    if not m or m[9].startswith("SURICATA "):
        return
    v, _ = day(datetime.datetime(int(m[3]), int(m[1]), int(m[2]), int(m[4]), int(m[5]), int(m[6])).astimezone().timestamp())
    s = v["ips"].setdefault(m[8], {"name": m[9][:200], "sev": int(m[10]), "n": 0})
    s["n"] += 1


def panel(l):
    e = json.loads(l)
    v, _ = day(e["t"] / 1000)
    if e["event"] == "login_ok":
        v["auth"]["ok"] += 1
    elif e["event"].startswith("login_"):
        v["auth"]["fail"] += 1


SOURCES = {"/var/log/gk-firewall/traffic.json": firewall, "/var/log/squid/gk/access.log": squid, "/var/log/suricata/eve.json": eve, "/var/log/suricata/fast.log": fast, "/var/log/gk-panel/panel.log": panel}


def feed(f, parse, size=None):
    n = 0
    for raw in f:
        if not raw.endswith(b"\n"):
            break                                           # linha ainda sendo escrita
        n += len(raw)
        try:
            parse(raw.decode("utf8", "replace").rstrip("\n"))
        except (ValueError, KeyError, IndexError, TypeError):
            pass
        if size and n >= size:
            break
    return n


def main():
    os.makedirs(OUT, exist_ok=True)
    st = f"{OUT}/.pos.json"
    try:
        pos = json.load(open(st))
    except (OSError, ValueError):
        pos = {}
    for path, parse in SOURCES.items():
        try:
            size = os.path.getsize(path)
            at = pos.get(path, 0)
            if size < at:
                for old, op in ((path + ".0", open), (path + ".1", open), (path + ".1.gz", gzip.open)):
                    if os.path.exists(old):
                        try:
                            with op(old, "rb") as f:
                                f.seek(at)
                                feed(f, parse)
                        except (OSError, EOFError, zlib.error):
                            pass
                        break
                at = 0
            with open(path, "rb") as f:
                f.seek(at)
                pos[path] = at + feed(f, parse, size - at if size > at else 1)
        except OSError:
            continue
    for k, v in days.items():
        for f in ("sites", "blocked", "dst", "ports", "hosts"):
            if len(v[f]) > TOP * 2:
                key = (lambda i: i[1]["c"] + i[1]["w"] + i[1]["d"]) if f == "hosts" else (lambda i: i[1])
                v[f] = dict(sorted(v[f].items(), key=key, reverse=True)[:TOP])
        with open(f"{OUT}/{k}.json.tmp", "w") as f:
            json.dump(v, f)
        os.replace(f"{OUT}/{k}.json.tmp", f"{OUT}/{k}.json")
    with open(st + ".tmp", "w") as f:                       # posição só depois dos dias: se cair no meio, reconta em vez de perder
        json.dump(pos, f)
    os.replace(st + ".tmp", st)
    for f in sorted(x for x in os.listdir(OUT) if re.match(r"^\d{4}-\d\d-\d\d\.json$", x))[:-KEEP]:
        os.remove(f"{OUT}/{f}")


main()
