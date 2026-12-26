"""Condições avançadas das regras (limites, horário, protocolo, TTL…), que o Open-NGFW não sabe gerar.

Ficam na própria regra, no campo livre "schedule", como "gk1:{json}": seguem junto na cópia e no backup. Vêm do painel,
então tudo é conferido aqui. Condição que não entra derruba a aplicação inteira: sem ela, a regra valeria para mais
gente do que a tela mostra.

Limites: numa regra que libera, valem até o teto (o excedente segue para as próximas regras); numa que bloqueia, só o
excedente é bloqueado. O filtro decide no primeiro pacote, então horário e limites valem para conexões novas.

Vários endereços ou listas (settings/lists.json): o backend só aceita um endereço por campo, então a regra guarda nele um
marcador de 240.0.0.0/4 (faixa que não existe na rede) e os itens de verdade em src/dst; aqui o marcador é trocado, no
filtro e no NAT. Se a troca não acontecer, a regra não casa com nada, em vez de valer para todos. Nas portas o marcador é 1.
Regras de NAT fazem o mesmo, com o "gk1:{json}" no campo livre "category" (só src, dst e dport)."""
import datetime, ipaddress, json, re, zoneinfo

TAG = "gk1:"
TZ = zoneinfo.ZoneInfo("America/Sao_Paulo")
ICMP = {"echo-request", "echo-reply", "destination-unreachable", "time-exceeded", "parameter-problem", "redirect", "timestamp-request"}
OPTS = {"lsrr", "ssrr", "rr", "ra"}
PER = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}
BY = {"src": ("ipv4_addr", "ip saddr"), "dst": ("ipv4_addr", "ip daddr"), "pair": ("ipv4_addr . ipv4_addr", "ip saddr . ip daddr")}
KEYS = {"inInv", "outInv", "sportInv", "dportInv", "proto", "mac", "dscp", "len", "ttl", "mss", "icmp", "opt", "via", "conns", "rate", "time", "src", "dst", "sport", "dport"}
HOLE = ipaddress.ip_network("240.0.0.0/4")
MAC = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")


class Bad(Exception):
    pass


def num(v, lo, hi):
    if type(v) is not int or not lo <= v <= hi:
        raise Bad(f"número fora de {lo}–{hi}")
    return v


def one(v, allowed):
    if not isinstance(v, str) or v not in allowed:
        raise Bad("opção desconhecida")
    return v


def span(v, hi):
    if not isinstance(v, list) or len(v) != 2:
        raise Bad("faixa inválida")
    a, b = num(v[0], 0, hi), num(v[1], 0, hi)
    if a > b:
        raise Bad("faixa invertida")
    return f"{a}-{b}" if a < b else str(a)


def parse(rule, field="schedule"):
    s = rule.get(field) or ""
    if not s.startswith(TAG):
        return {}
    try:
        x = json.loads(s[len(TAG):])
    except ValueError:
        raise Bad("formato inválido")
    if not isinstance(x, dict) or set(x) - KEYS:
        raise Bad("campo desconhecido")
    return x


class Book:
    """Listas do painel e objetos do backend: resolve cada item de um campo da regra."""
    def __init__(self, lists=None, addr=(), svc=()):
        raw = (lists or {}).get("lists") if isinstance(lists, dict) else None
        self.lists = {l["name"]: l for l in raw or [] if isinstance(l, dict) and isinstance(l.get("name"), str)}
        self.net = {o["name"]: o["value"].strip() for o in addr if o["address_type"] != "port"}
        self.port = {o["name"]: (o["dst_port"] or "").strip() for o in svc if (o["dst_port"] or "").strip()}
        self.port.update({o["name"]: o["value"].strip() for o in addr if o["address_type"] == "port"})

    def items(self, tok, kind):
        """valores crus de um item: ele mesmo, um objeto ou uma @lista"""
        if not isinstance(tok, str) or not tok:
            raise Bad("item inválido")
        if not tok.startswith("@"):
            return (self.port if kind == "port" else self.net if kind == "ip" else {}).get(tok, tok).split(",")
        l = self.lists.get(tok[1:])
        if not l or l.get("kind") != kind:
            raise Bad(f'a lista "{tok[1:]}" não existe mais')
        vals = [i.get("v") for i in l.get("items") or [] if isinstance(i, dict)]
        if not vals:
            raise Bad(f'a lista "{tok[1:]}" está vazia')
        return vals

    def all(self, toks, kind):
        if not isinstance(toks, list) or not toks:
            raise Bad("campo sem itens")
        return [str(v).strip() for t in toks for v in self.items(t, kind)]

    def nets(self, toks):
        spans = []
        for v in self.all(toks, "ip"):
            try:
                if "-" in v:
                    a, b = (int(ipaddress.IPv4Address(x.strip())) for x in v.split("-"))
                else:
                    n = ipaddress.IPv4Network(v, strict=False)
                    a, b = int(n[0]), int(n[-1])
            except ValueError:
                raise Bad(f"endereço inválido: {v[:40]}")
            spans.append((a, b))
        ip = ipaddress.IPv4Address
        return "{ " + ", ".join(str(ip(a)) if a == b else f"{ip(a)}-{ip(b)}" for a, b in merge(spans)) + " }"

    def ports(self, toks):
        spans = []
        for v in self.all(toks, "port"):
            m = re.fullmatch(r"(\d{1,5})(?:[-:](\d{1,5}))?", v)
            if not m or not 1 <= int(m[1]) <= int(m[2] or m[1]) <= 65535:
                raise Bad(f"porta inválida: {v[:40]}")
            spans.append((int(m[1]), int(m[2] or m[1])))
        return "{ " + ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in merge(spans)) + " }"

    def macs(self, toks):
        vals = sorted({str(v).strip().lower() for v in self.all(toks, "mac")})
        if not all(MAC.fullmatch(v) for v in vals):
            raise Bad("MAC inválido")
        return "{ " + ", ".join(vals) + " }"


def merge(spans):
    """junta faixas repetidas ou encostadas: o nftables recusa conjuntos com sobreposição"""
    out = []
    for a, b in sorted(spans):
        if a > b:
            raise Bad("faixa invertida")
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def windows(t):
    """Horário de Brasília -> trechos em UTC [(dias, início, fim)], em minutos. O kernel conta hora e dia em UTC."""
    if not isinstance(t, dict) or set(t) - {"from", "to", "days"}:
        raise Bad("horário inválido")
    def mins(v):
        m = isinstance(v, str) and re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", v)
        if not m:
            raise Bad("hora inválida")
        return int(m[1]) * 60 + int(m[2])
    a, b = mins(t.get("from")), mins(t.get("to"))
    if not isinstance(t.get("days"), list) or not t["days"]:
        raise Bad("nenhum dia escolhido")
    days = {num(d, 0, 6) for d in t["days"]}
    if a == b and len(days) == 7:
        return [(sorted(days), 0, 1440)]
    b += 1440 if b <= a else 0                              # vira a noite, ou o dia inteiro quando são iguais
    off = -int(datetime.datetime.now(TZ).utcoffset().total_seconds() // 60)
    out = {}
    for d in days:
        s, e = d * 1440 + a + off, d * 1440 + b + off
        while s < e:
            cut = min(e, (s // 1440 + 1) * 1440)
            out.setdefault((s % 1440, (cut - 1) % 1440 + 1), set()).add(s // 1440 % 7)
            s = cut
    return sorted((sorted(d), k[0], k[1]) for k, d in out.items())


def match_time(t):
    out = []
    for days, a, b in windows(t):
        m = "" if len(days) == 7 else f'meta day {{ {", ".join(map(str, days))} }} '
        if (a, b) != (0, 1440):
            m += f'meta hour "{a // 60:02d}:{a % 60:02d}:00"-"{(b - 1) // 60:02d}:{(b - 1) % 60:02d}:59" '
        out.append(m)
    return out


def matches(rule, x, book):
    """(condições, comandos de limite, declarações de conjuntos, alternativas de horário)"""
    rid, proto, way, allow = int(rule["id"]), rule["protocol"], rule["direction"], rule["action"] == "Allow"
    m, lim, sets = [], [], []
    def need(ok, why):
        if not ok:
            raise Bad(why)
    if "proto" in x:
        need(proto == "Any", "protocolo definido duas vezes")
        m.append(f'meta l4proto {num(x["proto"], 0, 255)}')
    if "mac" in x:
        need(way != "Outbound", "MAC só existe no que chega ao gateway")
        m.append(f'ether saddr {book.macs(x["mac"])}')
    if "dscp" in x:
        m.append(f'ip dscp {num(x["dscp"], 0, 63)}')
    if "len" in x:
        m.append(f'meta length {span(x["len"], 65535)}')
    if "ttl" in x:
        need(isinstance(x["ttl"], list) and len(x["ttl"]) == 2, "TTL inválido")
        m.append(f'ip ttl {dict(eq="", ne="!= ", lt="< ", gt="> ")[one(x["ttl"][0], ("eq", "ne", "lt", "gt"))]}{num(x["ttl"][1], 0, 255)}')
    if "mss" in x:
        need(proto == "TCP", "MSS só existe em TCP")
        m.append(f'tcp option maxseg size {span(x["mss"], 65535)}')
    if "icmp" in x:
        need(proto == "ICMP", "tipo de ICMP em outro protocolo")
        m.append(f'icmp type {one(x["icmp"], ICMP)}')
    if "opt" in x:
        m.append(f'ip option {one(x["opt"], OPTS)} exists')
    if "via" in x:
        need(way == "Both", "publicação só vale para tráfego que atravessa o gateway")
        m.append("ct status dnat" if one(x["via"], ("nat", "direct")) == "nat" else "ct status ! dnat")
    over = "" if allow else "over "
    if "rate" in x:
        r = x["rate"]
        need(isinstance(r, dict) and not set(r) - {"n", "per", "burst", "by"}, "limite inválido")
        n, per, burst = num(r.get("n"), 1, 1_000_000), one(r.get("per"), PER), num(r.get("burst"), 1, 1_000_000)
        by, txt = one(r.get("by"), ("all", *BY)), f"limit rate {over}{n}/{per} burst {burst} packets"
        if by == "all":
            lim.append(txt)
        else:
            kind, key = BY[by]
            sets.append(f"    set gk_rl_{rid} {{\n        type {kind}\n        size 65535\n        flags dynamic,timeout\n        timeout {max(60, PER[per] * 2)}s\n    }}\n")
            lim.append(f"update @gk_rl_{rid} {{ {key} {txt} }}")
    if "conns" in x:
        need(isinstance(x["conns"], list) and len(x["conns"]) == 2, "limite de conexões inválido")
        n, plen = num(x["conns"][0], 1, 65535), num(x["conns"][1], 8, 32)
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
        key = "ip saddr" + ("" if plen == 32 else " & " + ".".join(str(mask >> s & 255) for s in (24, 16, 8, 0)))
        sets.append(f"    set gk_cl_{rid} {{\n        type ipv4_addr\n        size 65535\n        flags dynamic\n    }}\n")
        lim.append(f"add @gk_cl_{rid} {{ {key} ct count {over}{n} }}")
    return m, lim, sets, match_time(x["time"]) if "time" in x else [""]


def invert(cond, x, rule):
    for k, word in (("inInv", "iifname"), ("outInv", "oifname"), ("sportInv", "sport"), ("dportInv", "dport")):
        if k not in x:
            continue
        if x[k] is not True or (k == "outInv" and rule.get("nat_enabled")):
            raise Bad('"exceto" na interface de saída não combina com NAT' if k == "outInv" else "campo inválido")
        cond, n = re.subn(rf"\b{word} (?!!=)", f"{word} != ", cond)
        if n != 1:
            raise Bad(f'"exceto" sem valor em {word}')
    return cond


def holes(rule, x, book):
    """marcador de endereço da regra -> conjunto de verdade"""
    out = {}
    for k, field in (("src", "source_ip"), ("dst", "destination_ip")):
        if k in x:
            mark = rule.get(field) or ""
            try:
                ok = ipaddress.IPv4Address(mark) in HOLE
            except ValueError:
                ok = False
            if not ok:
                raise Bad("lista de endereços sem marcador")
            out[mark] = (k, book.nets(x[k]))
        elif re.match(r"2[45]\d\.", rule.get(field) or ""):
            raise Bad("marcador sem a lista de endereços")
    return out


def fill_ports(cond, x, book):
    for k in ("sport", "dport"):
        if k in x:
            val = book.ports(x[k])
            cond, n = re.subn(rf"\b{k} 1(?= )", lambda _: f"{k} {val}", cond)
            if n != 1:
                raise Bad("lista de portas sem marcador")
    return cond


def fill_nets(text, marks):
    """Troca os marcadores no filtro e no NAT. No NAT o backend esquece o "exceto" da origem: é reposto aqui."""
    for mark, (rid, k, val, inv) in marks.items():
        def swap(m, k=k, val=val, inv=inv):
            nat = m[0].rstrip().endswith("masquerade")
            return re.sub(rf"\bip {k[0]}addr (!= )?{re.escape(mark)}(?= )", lambda a: f"ip {k[0]}addr {a[1] or ('!= ' if nat and inv else '')}{val}", m[0])
        text = re.sub(rf"^.*\b{re.escape(mark)}(?= ).*$", swap, text, flags=re.M)
        if val not in text:
            raise Bad(f"Regra #{rid}: a lista de endereços não entrou.")
    for lm in re.finditer(r"\bip [sd]addr (?:!= )?(\d{1,3}(?:\.\d{1,3}){3})\b", text):
        try:
            a = ipaddress.IPv4Address(lm.group(1))
        except ValueError:
            continue
        if a in HOLE and str(a) != "255.255.255.255":
            raise Bad("Sobrou um marcador de lista nas regras.")
    return text


def nat_lists(n, book):
    """(marcadores de endereço, conjunto de portas ou None) de uma regra de NAT"""
    x = parse(n, "category")
    if set(x) - {"src", "dst", "dport"}:
        raise Bad("campo desconhecido")
    kind = n.get("nat_type")
    # no SNAT a "origem" é o campo original_ip; no DNAT, source_ip (e original_ip é o destino)
    fields = {"DNAT": {"src": "source_ip", "dst": "original_ip"}, "SNAT": {"src": "original_ip"}}.get(kind, {})
    if set(x) - set(fields) - ({"dport"} if kind == "DNAT" else set()):
        raise Bad("este tipo de NAT não aceita a lista")
    marks = {}
    for k in ("src", "dst"):
        value = n.get(fields.get(k, "")) or ""
        if k in x:
            try:
                ok = ipaddress.IPv4Address(value) in HOLE
            except ValueError:
                ok = False
            if not ok:
                raise Bad("lista de endereços sem marcador")
            marks[value] = (k, book.nets(x[k]))
    for field in ("source_ip", "original_ip"):
        value = n.get(field) or ""
        try:
            is_hole = ipaddress.IPv4Address(value) in HOLE and value != "255.255.255.255"
        except ValueError:
            is_hole = False
        if is_hole and value not in marks:
            raise Bad("marcador sem a lista de endereços")
    return marks, book.ports(x["dport"]) if "dport" in x else None


def nat_ports(text, ports):
    """Troca a porta-marcador nas linhas de cada regra de NAT, achadas pelo contador que o firewall.py põe nelas."""
    for nid, (tag, val) in ports.items():
        done = 0
        def swap(m):
            nonlocal done
            line, n = re.subn(r"\bdport 1(?= )", lambda _: f"dport {val}", m[0])
            done += n
            return line
        text = re.sub(rf'^.*counter name "n{tag}" .*$', swap, text, flags=re.M)
        if not done:
            raise Bad(f"NAT {nid}: a lista de portas não entrou.")
    return text


def inject(text, rules, book=None, nats=()):
    """Acrescenta as condições às linhas já marcadas com gk-rule:<id>. Levanta Bad se alguma não puder entrar."""
    todo, sets, marks, book = {}, [], {}, book or Book()
    for r in rules:
        if r.get("enabled"):
            try:
                x = parse(r)
                for mark, (k, val) in holes(r, x, book).items():
                    if mark in marks:
                        raise Bad("marcador repetido em outra regra; abra e salve a regra de novo")
                    marks[mark] = (r["id"], k, val, bool(r.get("source_invert")))
                if x:
                    todo[str(r["id"])] = (r, x, matches(r, x, book))
            except Bad as e:
                raise Bad(f'Regra #{r["id"]}: {e}.')
    ports = {}
    for n in nats:
        if not n.get("enabled"):
            continue
        name = str(n.get("comment") or n["id"])[:60]
        try:
            found, val = nat_lists(n, book)
        except Bad as e:
            raise Bad(f'NAT "{name}": {e}.')
        for mark, (k, v) in found.items():
            if mark in marks:
                raise Bad(f'NAT "{name}": marcador repetido; abra e salve a regra de novo.')
            marks[mark] = (name, k, v, False)
        if val:
            ports[name + " " + str(n["id"])] = (re.sub(r"[^a-z0-9]", "", str(n["id"]).lower())[:12], val)
    out = []
    for line in text.splitlines():
        m = re.search(r'comment "gk-rule:(\d+)"$', line)
        if not m or m[1] not in todo:
            out.append(line)
            continue
        r, x, (cond, lim, decl, times) = todo.pop(m[1])
        p = re.match(r"(\s+)(.*?)((?:limit rate |log prefix |meta mark set |ct mark set ).*)$", line)
        try:
            head = invert(fill_ports(p[2], x, book), x, r)
        except Bad as e:
            raise Bad(f'Regra #{r["id"]}: {e}.')
        out += [p[1] + head + "".join(c + " " for c in cond) + t + "".join(l + " " for l in lim) + p[3] for t in times]
        sets += decl
    if todo:
        raise Bad("Condições avançadas sem a linha correspondente nas regras " + ", ".join("#" + i for i in todo) + ".")
    out = nat_ports(fill_nets("\n".join(out) + "\n", marks), ports)
    return out.replace("table inet open_ngfw {\n", "table inet open_ngfw {\n" + "".join(sets), 1)


def mark(rules, book=None, nats=()):
    """Entra na impressão digital das regras, com o conteúdo das listas e objetos usados. Mesma conta em app/intel/firewall/route.ts."""
    out, book = "", book or Book()
    for r in sorted((r for r in rules if r.get("enabled") and (r.get("schedule") or "").startswith(TAG)), key=lambda r: int(r["id"])):
        out += f'\n{r["id"]}={r["schedule"]}'
        x = parse(r)
        for k, kind in (("src", "ip"), ("dst", "ip"), ("sport", "port"), ("dport", "port"), ("mac", "mac")):
            if k in x:
                out += f"\n{k}=" + ",".join(book.all(x[k], kind))
    for n in sorted((n for n in nats if n.get("enabled") and (n.get("category") or "").startswith(TAG)), key=lambda n: str(n["id"])):
        out += f'\nn{n["id"]}={n["category"]}'
        x = parse(n, "category")
        for k, kind in (("src", "ip"), ("dst", "ip"), ("dport", "port")):
            if k in x:
                out += f"\n{k}=" + ",".join(book.all(x[k], kind))
    return out
