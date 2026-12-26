#!/usr/bin/env python3
"""Notificações via Webhook (webhook-apply / run) e gatilho opcional de auto-quarentena por score NDR.

Suporta: Slack, Microsoft Teams, Discord, Telegram e Webhook JSON genérico (com HMAC-SHA256 opcional).
Proteção SSRF: aceita apenas https:// ou http:// privado (RFC1918), bloqueia loopback/link-local/
unspecified/multicast após resolução DNS e recusa redirecionamentos 3xx.
"""
import datetime, hashlib, hmac, html, ipaddress, json, os, re, socket, sys, time
import urllib.error, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import STATE, die, run, write

PUBLIC = f"{STATE}/notify.json"
PRIV_STATE = f"{STATE}/notify-state.json"
FAST_LOG = os.environ.get("GK_FAST_LOG", "/var/log/suricata/fast.log")
CH_URL = os.environ.get("GK_CLICKHOUSE_URL", "http://127.0.0.1:8123")
CH_KEY = os.environ.get("GK_CLICKHOUSE_KEY_FILE", "/etc/gk-ngfw-logs/read.key")
FAST_RE = re.compile(
    r"^\d\d/\d\d/\d{4}-\d\d:\d\d:\d\d\.\d+\s+.*?\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\] "
    r"(?:\[Classification: .*?\] )?\[Priority: (\d+)\](?: \{\S+\} (\S+) -> (\S+))?"
)
SEV_COLOR = {"critical": "DC2626", "high": "EA580C", "warning": "D97706", "info": "2563EB"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Redirecionamento HTTP recusado por segurança.")


def _ip_blocked(addr):
    return (
        addr.is_loopback
        or addr.is_unspecified
        or addr.is_link_local
        or addr.is_multicast
    )


def validate_webhook_url(url):
    url = str(url or "").strip()
    if not url or len(url) > 1000 or any(c.isspace() or ord(c) < 32 for c in url):
        return False, "URL inválida."
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        return False, "Use https:// (ou http:// apenas para IP privado na LAN)."
    host = parsed.hostname
    # Verifica IP literal ou resolve DNS
    addrs = []
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                addrs.append(ipaddress.ip_address(info[4][0].split("%")[0]))
        except OSError:
            return False, "Não foi possível resolver o host do webhook."
    if not addrs:
        return False, "Host sem endereço IP válido."
    for addr in addrs:
        if _ip_blocked(addr):
            return False, "Endereço de destino bloqueado (loopback, link-local, multicast ou indefinido)."
        if parsed.scheme == "http" and not addr.is_private:
            return False, "HTTP sem TLS só é permitido para endereços privados (RFC1918)."
    return True, ""


def format_payload(kind, ev, target=None):
    target = target or {}
    title = str(ev.get("title") or "Alerta GateKeeper")
    detail = str(ev.get("detail") or "")
    host = str(ev.get("host") or "")
    sev = str(ev.get("severity") or "info").lower()
    summary = f"[{sev.upper()}] {title}" + (f" ({host})" if host else "")
    body_text = f"{summary}\n{detail}".strip()

    if kind == "slack":
        return {"text": f"*{summary}*\n{detail}".strip()}
    if kind == "discord":
        return {"content": f"**{summary}**\n{detail}".strip()[:1900]}
    if kind == "teams":
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": summary,
            "themeColor": SEV_COLOR.get(sev, "2563EB"),
            "title": title,
            "text": detail + (f"\n\nHost: `{host}`" if host else ""),
        }
    if kind == "telegram":
        return {
            "chat_id": str(target.get("chat_id") or ""),
            "text": f"<b>{html.escape(summary)}</b>\n{html.escape(detail)}",
            "parse_mode": "HTML",
        }
    return {
        "gateway": socket.gethostname(),
        "event": str(ev.get("event") or "alert"),
        "severity": sev,
        "title": title,
        "detail": detail,
        "host": host or None,
        "at": ev.get("at") or datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }


def send_webhook(target, ev):
    url = str(target.get("url") or "").strip()
    ok_url, err = validate_webhook_url(url)
    if not ok_url:
        return False, 0, err
    kind = str(target.get("kind") or "generic")
    payload = format_payload(kind, ev, target)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "GateKeeper-NGFW/1"}
    secret = str(target.get("secret") or "")
    if kind == "generic" and secret:
        sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers["X-GateKeeper-Signature"] = f"sha256={sig}"
    req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=8) as resp:
            return 200 <= resp.status < 300, resp.status, ""
    except urllib.error.HTTPError as e:
        return False, e.code, f"HTTP {e.code}"
    except Exception as e:
        return False, 0, re.sub(r"/bot[^/\s]+", "/bot***", str(e))[:140]


def load_priv_state():
    try:
        return json.load(open(PRIV_STATE))
    except (OSError, ValueError):
        return {"fast_pos": None, "fast_ino": None, "links": {}, "q_hosts": [], "sent": {}}


def save_priv_state(st):
    # limpa cooldowns muito antigos (> 7 dias)
    cutoff = time.time() - 7 * 86400
    st["sent"] = {k: v for k, v in (st.get("sent") or {}).items() if v > cutoff}
    write(PRIV_STATE, json.dumps(st), 0o600)


def load_public():
    try:
        return json.load(open(PUBLIC))
    except (OSError, ValueError):
        return {"enabled": False, "targets": 0, "history": [], "at": None}


def save_public(enabled, target_count, history):
    write(PUBLIC, json.dumps({
        "enabled": bool(enabled),
        "targets": int(target_count),
        "history": history[:50],
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }), 0o640, "ngfw")


def strip_port(ep):
    if not ep:
        return ""
    m = re.match(r"^\[([0-9a-fA-F:]+)\]:\d+\Z", ep)
    if m:
        return m.group(1)
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+\Z", ep)
    if m:
        return m.group(1)
    return ep


def check_ips_events(st, triggers):
    events = []
    if not os.path.exists(FAST_LOG):
        return events
    try:
        fs = os.stat(FAST_LOG)
    except OSError:
        return events
    if st.get("fast_ino") is None or st.get("fast_ino") != fs.st_ino or fs.st_size < (st.get("fast_pos") or 0):
        # primeira execução ou rotação: começa no fim para não disparar histórico inteiro
        st["fast_ino"], st["fast_pos"] = fs.st_ino, fs.st_size
        return events
    pos = st.get("fast_pos") or 0
    if fs.st_size == pos:
        return events
    want_high = bool(triggers.get("ips_high"))
    want_crit = bool(triggers.get("ips_critical", True))
    try:
        with open(FAST_LOG, "rb") as f:
            f.seek(pos)
            chunk = f.read(min(2_000_000, fs.st_size - pos))
            st["fast_pos"] = f.tell()
    except OSError:
        return events
    for line in chunk.decode("utf-8", "replace").splitlines():
        m = FAST_RE.match(line)
        if not m:
            continue
        sid, msg, prio, src, dst = m.group(1), m.group(2), m.group(3), strip_port(m.group(4)), strip_port(m.group(5))
        if msg.startswith("SURICATA "):
            continue
        if prio == "1" and want_crit:
            sev = "critical"
        elif prio == "2" and want_high:
            sev = "high"
        else:
            continue
        events.append({
            "event": f"ips_{sev}",
            "severity": sev,
            "key": f"ips:{sid}:{src}",
            "title": msg[:120],
            "detail": f"SID {sid} · {src} -> {dst}",
            "host": src,
        })
    return events


def check_links(st, triggers):
    events = []
    if not triggers.get("wan_link", True):
        return events
    try:
        data = json.load(open("/run/gk-ngfw/stats.json"))
    except (OSError, ValueError):
        return events
    prev = st.get("links") or {}
    curr = {}
    for name, info in (data.get("links") or {}).items():
        if not isinstance(info, dict):
            continue
        ok = bool(info.get("ok", True))
        curr[name] = ok
        if name in prev and prev[name] != ok:
            events.append({
                "event": "wan_link",
                "severity": "critical" if not ok else "info",
                "key": f"link:{name}:{int(ok)}",
                "title": f"Link {name} {'voltou' if ok else 'caiu'}",
                "detail": f"Perda atual: {info.get('loss', '?')}% · RTT: {info.get('rtt', '—')} ms",
                "host": name,
            })
    st["links"] = curr
    return events


def check_quarantine(st, triggers):
    events = []
    try:
        q = json.load(open(f"{STATE}/quarantine.json"))
    except (OSError, ValueError):
        return events
    prev = set(st.get("q_hosts") or [])
    curr_map = {f"{h['kind']}:{h['target']}": h for h in (q.get("hosts") or []) if isinstance(h, dict)}
    curr = set(curr_map.keys())
    if triggers.get("quarantine", True):
        for k in sorted(curr - prev):
            h = curr_map[k]
            events.append({
                "event": "quarantine",
                "severity": "warning",
                "key": f"q_add:{k}",
                "title": f"Host em quarentena: {h['target']}",
                "detail": f"Motivo: {h.get('reason', '-')} · por {h.get('by', 'admin')}",
                "host": h["target"],
            })
        for k in sorted(prev - curr):
            events.append({
                "event": "quarantine",
                "severity": "info",
                "key": f"q_del:{k}",
                "title": f"Host liberado da quarentena: {k.split(':', 1)[-1]}",
                "detail": "Isolamento removido ou expirado.",
                "host": k.split(":", 1)[-1],
            })
    st["q_hosts"] = sorted(curr)
    return events


# Caminho novo na rede (gk.paths, ver fluxos/caminhos.sql). Só depois de LEARN_DAYS (mesmo número em lib/paths.ts): antes
# disso, inédito é só rotina que ainda não tinha acontecido. Cliente que tentou uma vez só não conta.
LEARN_DAYS = 14
SENSITIVE = {21, 22, 23, 135, 139, 389, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8291, 8728, 9200, 27017}


def check_new_paths(st, triggers):
    if triggers.get("new_path", True) is False:
        return []
    now, seen = time.time(), st.get("paths") or {}
    try:
        age = ch_query("SELECT toUnixTimestamp(min(first)) AS s FROM gk.paths WHERE seen = 'borda'")
        since = int(age[0]["s"]) if age else 0
        if not since or now - since < LEARN_DAYS * 86400:
            return []
        rows = ch_query(
            "SELECT a, b, port, proto, sum(n) AS c, anyLast(ex_a) AS ea, anyLast(ex_b) AS eb FROM gk.paths GROUP BY a, b, port, proto "
            "HAVING min(first) > now() - 1800 AND (NOT endsWith(a, '/24') OR c > 1) ORDER BY a, b, port LIMIT 200")
    except Exception as e:
        print("caminhos novos: banco não respondeu:", str(e)[:120], flush=True)
        return []
    by = {}
    for r in rows:
        k = f"{r['a']}|{r['b']}|{r['port']}|{r['proto']}"
        if k not in seen:
            by.setdefault(r["a"], []).append(r)
        seen[k] = now
    st["paths"] = {k: v for k, v in seen.items() if now - v < 7200}
    events = []
    for a, l in by.items():
        risky = a == "internet" or any(int(r["port"]) in SENSITIVE for r in l)
        lines = [f"{r['ea']} -> {r['eb']} {r['proto']} {int(r['port']) or 'porta alta'}" for r in l[:8]]
        events.append({
            "event": "new_path",
            "severity": "high" if risky else "warning",
            # a chave leva o conteúdo: outro caminho novo da mesma origem não fica preso no intervalo mínimo
            "key": "path:" + hashlib.sha256("|".join(sorted(f"{r['a']}{r['b']}{r['port']}{r['proto']}" for r in l)).encode()).hexdigest()[:16],
            "title": f"Caminho novo na rede: {'da internet para dentro' if a == 'internet' else a}",
            "detail": "\n".join(lines) + (f"\ne mais {len(l) - 8}" if len(l) > 8 else ""),
            "host": "" if a == "internet" else a,
        })
    return events


def ch_query(sql):
    if not os.path.exists(CH_KEY):
        return []
    key = open(CH_KEY, "r", encoding="utf-8").read().strip()
    req = urllib.request.Request(
        f"{CH_URL}/",
        data=(sql + " FORMAT JSONEachRow").encode("utf-8"),
        headers={"X-ClickHouse-User": "gk_read", "X-ClickHouse-Key": key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        txt = r.read().decode("utf-8", "replace")
    return [json.loads(l) for l in txt.splitlines() if l.strip()]


def check_ndr_and_auto_quarantine(triggers):
    q_cfg = gklib.settings("quarantine")
    auto_on = isinstance(q_cfg, dict) and q_cfg.get("auto") is True and q_cfg.get("enabled", True) is not False
    want_ndr = bool(triggers.get("ndr_high"))
    if not auto_on and not want_ndr:
        return []
    try:
        rows = ch_query(
            "SELECT src, "
            "uniqExactIf(id, mod = 'ips' AND severity = 'Critical') AS ips_crit, "
            "uniqExactIf(id, mod = 'ips' AND severity = 'High') AS ips_high, "
            "uniqExactIf(id, mod = 'threats' AND startsWith(rule, 'virus_')) AS virus, "
            "uniqExactIf(dst, match(dst, '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.)')) AS lateral_dst "
            "FROM gk.events "
            "WHERE t >= now64(3, 'UTC') - toIntervalHour(6) "
            "AND match(src, '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.)') "
            "GROUP BY src HAVING ips_crit > 0 OR ips_high >= 3 OR virus > 0 OR lateral_dst >= 25 "
            "LIMIT 30"
        )
    except Exception:
        return []
    events = []
    auto_score = max(50, min(100, int(q_cfg.get("auto_score") or 80))) if isinstance(q_cfg, dict) else 80
    auto_hours = max(1, min(168, int(q_cfg.get("auto_hours") or 4))) if isinstance(q_cfg, dict) else 4
    changed_q = False
    for r in rows:
        ip = str(r.get("src") or "")
        score = min(100, int(r.get("ips_crit") or 0) * 40 + int(r.get("ips_high") or 0) * 15 + int(r.get("virus") or 0) * 45 + (30 if int(r.get("lateral_dst") or 0) >= 25 else 0))
        if score >= 60 and want_ndr:
            events.append({
                "event": "ndr_high",
                "severity": "critical" if score >= 80 else "high",
                "key": f"ndr:{ip}",
                "title": f"Anomalia NDR (score {score}): {ip}",
                "detail": f"IPS crítico: {r.get('ips_crit')} · IPS alto: {r.get('ips_high')} · Vírus: {r.get('virus')} · Destinos internos: {r.get('lateral_dst')}",
                "host": ip,
            })
        if auto_on and score >= auto_score:
            import quarantine
            self_ips, self_macs = quarantine.self_identities()
            prot_nets, prot_macs = quarantine.parse_protected(q_cfg.get("protected"))
            if quarantine.is_protected(ip, "ip", self_ips, self_macs, prot_nets, prot_macs):
                continue
            hosts = q_cfg.setdefault("hosts", [])
            if any(h.get("target") == ip for h in hosts if isinstance(h, dict)):
                continue
            now = int(time.time())
            hosts.append({
                "target": ip,
                "kind": "ip",
                "reason": f"Auto-quarentena NDR (score {score})",
                "added_at": now,
                "expires_at": now + auto_hours * 3600,
                "by": "auto-ndr",
            })
            changed_q = True
    if changed_q:
        write(f"{STATE}/settings/quarantine.json", json.dumps(q_cfg), 0o640, "ngfw")
        run("python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantine.py"), "apply")
    return events


def apply():
    cfg = gklib.settings("webhooks")
    if not isinstance(cfg, dict):
        die("Configuração de webhooks inválida.")
    enabled = cfg.get("enabled") is True
    targets = [t for t in (cfg.get("targets") or []) if isinstance(t, dict) and t.get("enabled", True)]
    if enabled and targets:
        for t in targets:
            ok, err = validate_webhook_url(t.get("url"))
            if not ok:
                die(f"Destino '{t.get('name', '?')}': {err}")
        run("systemctl", "enable", "--now", "gk-ngfw-notify.timer")
        msg = f"Notificações ativas: {len(targets)} destino(s) configurado(s)."
    else:
        run("systemctl", "disable", "--now", "gk-ngfw-notify.timer")
        msg = "Notificações desligadas."
    pub = load_public()
    save_public(enabled and bool(targets), len(targets), pub.get("history") or [])
    print(msg)


def run_once():
    # mantém contadores e expirados da quarentena em dia mesmo sem webhook ativo
    if os.path.exists(f"{STATE}/nft.d/quarantine.nft"):
        run("python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantine.py"), "status")
    cfg = gklib.settings("webhooks")
    if not isinstance(cfg, dict):
        return
    triggers = cfg.get("triggers") if isinstance(cfg.get("triggers"), dict) else {}
    events = check_ndr_and_auto_quarantine(triggers)
    if cfg.get("enabled") is not True:
        return
    targets = [t for t in (cfg.get("targets") or []) if isinstance(t, dict) and t.get("enabled", True)]
    if not targets:
        return
    st = load_priv_state()
    events = check_ips_events(st, triggers) + check_links(st, triggers) + check_quarantine(st, triggers) + check_new_paths(st, triggers) + events
    cooldown = max(1, min(1440, int(cfg.get("cooldown_min") or 15))) * 60
    sent_map = st.setdefault("sent", {})
    pub = load_public()
    history = list(pub.get("history") or [])
    now = time.time()
    for ev in events:
        key = str(ev.get("key") or ev.get("event"))
        if now - float(sent_map.get(key) or 0) < cooldown:
            continue
        sent_map[key] = now
        for t in targets:
            ok, code, err = send_webhook(t, ev)
            history.insert(0, {
                "at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "target": str(t.get("name") or t.get("kind") or "webhook")[:60],
                "event": ev.get("event"),
                "title": ev.get("title"),
                "ok": ok,
                "status": code,
                "error": err,
            })
    save_priv_state(st)
    save_public(True, len(targets), history)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "apply"
    if cmd == "run":
        run_once()
    else:
        apply()
