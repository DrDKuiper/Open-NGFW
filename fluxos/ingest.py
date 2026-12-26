#!/usr/bin/env python3
"""Passa os arquivos fechados do nfcapd para o ClickHouse (gk.flows) e os apaga. Roda como ngfw.

Os registros vêm da rede (UDP): o nfdump os decodifica e aqui só entra número e endereço que o ipaddress aceita."""
import glob, ipaddress, json, os, subprocess, time, urllib.request

SPOOL = os.environ.get("GK_FLOW_SPOOL", "/var/lib/gk-fluxos")
URL = "http://127.0.0.1:8123/"
DAYS = int(os.environ.get("GK_FLOW_DAYS", 30))
MAX = float(os.environ.get("GK_FLOW_MAX_GB", 20)) * 1e9
KEY_PATH = os.environ.get("GK_CLICKHOUSE_KEY_FILE") or (
    os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "ingest.key")
    if os.environ.get("CREDENTIALS_DIRECTORY")
    else "/etc/gk-ngfw-logs/ingest.key"
)
FMT = "fmt:%tsr|%sa|%da|%sp|%dp|%pr|%pkt|%byt|%nsa|%nda|%nsp|%ndp|%ra"
PROTO = {"6": "TCP", "17": "UDP", "1": "ICMP", "47": "GRE", "50": "ESP", "2": "IGMP", "58": "ICMPv6"}


def sql(q, data=None):
    with open(KEY_PATH) as f:
        key = f.read().strip()
    req = urllib.request.Request(URL, data=(q + "\n" + (data or "")).encode(), headers={"X-ClickHouse-User": "gk_ingest", "X-ClickHouse-Key": key})
    return urllib.request.urlopen(req, timeout=60).read().decode()


def addr(s):
    try:
        a = str(ipaddress.ip_address(s.strip()))
        return "" if a in ("0.0.0.0", "::") else a
    except ValueError:
        return ""


def num(s, top):
    s = s.strip().split(".")[0]                             # ICMP vem como tipo.código
    return min(int(s), top) if s.isdigit() else 0


def rows(text):
    for line in text.splitlines():
        c = [x.strip() for x in line.split("|")]
        if len(c) != 13:
            continue
        try:
            t = float(c[0])
        except ValueError:
            continue
        src, dst = addr(c[1]), addr(c[2])
        if not src or not dst or abs(t - time.time()) > 2 * 86400:
            continue
        yield {"t": f"{t:.3f}", "src": src, "dst": dst, "sport": num(c[3], 65535), "dport": num(c[4], 65535), "proto": PROTO.get(c[5], c[5][:8]),
               "packets": num(c[6], 2**63), "bytes": num(c[7], 2**63), "nsrc": addr(c[8]), "ndst": addr(c[9]), "nsport": num(c[10], 65535), "ndport": num(c[11], 65535), "exporter": addr(c[12])}


def load(path):
    r = subprocess.run(["nfdump", "-r", path, "-q", "-N", "-o", FMT], capture_output=True, text=True, timeout=300)
    if r.returncode:
        raise RuntimeError(r.stderr[:200])
    batch = [json.dumps(x) for x in rows(r.stdout)]
    for i in range(0, len(batch), 50000):
        sql("INSERT INTO gk.flows FORMAT JSONEachRow", "\n".join(batch[i:i + 50000]))
    return len(batch)


def prune():
    parts = [l.split("\t") for l in sql("SELECT partition, sum(bytes_on_disk) FROM system.parts WHERE active AND database='gk' AND table='flows' GROUP BY partition ORDER BY partition FORMAT TSV").split("\n") if l]
    total, oldest = sum(int(n) for _, n in parts), time.strftime("%Y%m%d", time.gmtime(time.time() - DAYS * 86400))
    while len(parts) > 1 and (parts[0][0] < oldest or total > MAX):
        p, n = parts.pop(0)
        if p.isdigit():
            sql(f"ALTER TABLE gk.flows DROP PARTITION {p}")
            total -= int(n)


def main():
    nextp, down = 0, False
    while True:
        try:
            for f in sorted(glob.glob(f"{SPOOL}/nfcapd.[0-9]*")):
                if time.time() - os.path.getmtime(f) > 2 * 86400:   # banco fora por muito tempo: não enche o disco
                    os.remove(f)
                    continue
                try:
                    load(f)
                except RuntimeError as e:                   # arquivo estragado não trava a fila
                    print("arquivo descartado:", e, flush=True)
                os.remove(f)
            if time.time() > nextp:
                prune()
                nextp = time.time() + 3600
            down = False
        except (OSError, subprocess.TimeoutExpired) as e:
            if not down:
                print("sem gravar, tentando de novo:", e, flush=True)
            down = True
        time.sleep(10)


if __name__ == "__main__":
    main()
