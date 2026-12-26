#!/usr/bin/env python3
"""Controle de banda real anti-bufferbloat com CAKE / FQ-CoDel via tc (qos-apply / status)."""
import json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import STATE, die, run, write

PUBLIC = f"{STATE}/qos.json"
APPLIED = f"{STATE}/qos-applied.json"
IF_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}\Z")


def valid_iface(name):
    return bool(name and name != "lo" and IF_RE.match(name) and os.path.isdir(f"/sys/class/net/{name}"))


def build_tc_cmd(mode, iface, bw_mbps, overhead="ethernet", diffserv="diffserv4", nat=True):
    bw = max(1, min(100_000, int(bw_mbps)))
    if mode == "fq_codel":
        return ["tc", "qdisc", "replace", "dev", iface, "root", "fq_codel"]
    cmd = ["tc", "qdisc", "replace", "dev", iface, "root", "cake", "bandwidth", f"{bw}mbit"]
    if diffserv in ("diffserv4", "diffserv3", "diffserv8", "besteffort"):
        cmd.append(diffserv)
    if overhead == "ethernet":
        cmd.append("ethernet")
    elif overhead == "pppoe-ptm":
        cmd.append("pppoe-ptm")
    if nat:
        cmd.append("nat")
    cmd.append("wash")
    return cmd


def read_stats(ifaces):
    out = {}
    for dev in ifaces:
        rc, txt, _ = run("tc", "-s", "-j", "qdisc", "show", "dev", dev)
        if rc != 0 or not txt:
            continue
        try:
            items = json.loads(txt)
            root = next((q for q in items if q.get("parent") == "root" or q.get("root")), items[0] if items else None)
            if root:
                out[dev] = {
                    "kind": root.get("kind"),
                    "bytes": int(root.get("bytes", 0)),
                    "packets": int(root.get("packets", 0)),
                    "drops": int(root.get("drops", 0)),
                    "overlimits": int(root.get("overlimits", 0)),
                    "backlog": int(root.get("backlog", 0)),
                }
        except (ValueError, KeyError, TypeError):
            pass
    return out


def apply():
    cfg = gklib.settings("qos")
    if not isinstance(cfg, dict):
        die("Configuração QoS inválida.")
    enabled = cfg.get("enabled") is True
    mode = "fq_codel" if cfg.get("mode") == "fq_codel" else "cake"
    prev = []
    try:
        prev = json.load(open(APPLIED))
    except (OSError, ValueError):
        pass
    rules = []
    if enabled:
        for r in cfg.get("rules") or []:
            if not isinstance(r, dict):
                continue
            dev = str(r.get("iface") or "").strip()
            if not valid_iface(dev):
                die(f"Interface QoS inválida ou ausente: {dev[:20]}")
            bw = max(1, min(100_000, int(r.get("bandwidth_mbps") or 100)))
            overhead = str(r.get("overhead") or "ethernet")
            diffserv = str(r.get("diffserv") or "diffserv4")
            nat = r.get("nat", True) is not False
            rules.append({"iface": dev, "bandwidth_mbps": bw, "overhead": overhead, "diffserv": diffserv, "nat": nat})

    active_devs = [r["iface"] for r in rules]
    for old_dev in prev:
        if old_dev not in active_devs and valid_iface(old_dev):
            run("tc", "qdisc", "del", "dev", old_dev, "root")

    applied = []
    for r in rules:
        cmd = build_tc_cmd(mode, r["iface"], r["bandwidth_mbps"], r["overhead"], r["diffserv"], r["nat"])
        rc, _, err = run(*cmd)
        if rc:
            # fallback seguro para fq_codel se sch_cake não aceitar algum parâmetro
            if mode == "cake":
                fb = build_tc_cmd("fq_codel", r["iface"], r["bandwidth_mbps"])
                rc2, _, err2 = run(*fb)
                if rc2:
                    die(f"Falha ao aplicar QoS em {r['iface']}: {(err2 or err).strip()[:160]}")
                applied.append(r["iface"])
                continue
            die(f"Falha ao aplicar QoS em {r['iface']}: {err.strip()[:160]}")
        applied.append(r["iface"])

    write(APPLIED, json.dumps(applied), 0o600)
    stats = read_stats(applied)
    write(PUBLIC, json.dumps({
        "enabled": enabled,
        "mode": mode,
        "interfaces": applied,
        "stats": stats,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }), 0o640, "ngfw")
    print("QoS desligado (filas padrão restauradas)." if not enabled or not applied else f"QoS {mode.upper()} ativo em: {', '.join(applied)}.")


def status():
    try:
        applied = json.load(open(APPLIED))
    except (OSError, ValueError):
        applied = []
    cfg = gklib.settings("qos")
    if not isinstance(cfg, dict):
        return
    write(PUBLIC, json.dumps({
        "enabled": cfg.get("enabled") is True,
        "mode": "fq_codel" if cfg.get("mode") == "fq_codel" else "cake",
        "interfaces": applied,
        "stats": read_stats(applied),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }), 0o640, "ngfw")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "status":
        status()
    else:
        apply()
