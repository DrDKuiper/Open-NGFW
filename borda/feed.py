#!/usr/bin/env python3
"""Envia ao roteador de borda o que o gateway decidiu bloquear (lista própria gk_ban, sempre com validade).

Vai só o que é daqui: detecções locais do CrowdSec (origem crowdsec/cscli) e os bloqueios manuais do painel. A lista
comunitária (CAPI) fica de fora. Só mexe na lista gk_ban; sem uma regra no roteador que a use, ela não bloqueia nada.
--conferir: lê e mostra o que faria, sem gravar."""
import ipaddress, json, os, re, socket, sys, urllib.request

LIST = "gk_ban"
ROUTER = (os.environ.get("GK_ROUTER", "10.0.0.254"), int(os.environ.get("GK_ROUTER_PORT", "8728")))
USER = os.environ.get("GK_ROUTER_USER", "waf")
LAPI = os.environ.get("GK_LAPI", "http://127.0.0.1:8080/v1/decisions/stream?startup=true&origins=crowdsec,cscli")
CRED = os.environ.get("CREDENTIALS_DIRECTORY", "/etc/gk-ngfw-borda")
SETTINGS = os.environ.get("GK_SETTINGS", "/var/lib/gk-ngfw-fix/settings/crowdsec.json")
NEVER = os.environ.get("GK_NEVER", "/etc/gk-ngfw-borda/nunca.txt")
MAX, DAY = 2000, 86400


def net(text):
    """IPv4 público, /24 ou mais específico; qualquer outra coisa não vai para a borda."""
    try:
        n = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    return n if n.version == 4 and n.prefixlen >= 24 and n.is_global and not n.is_multicast else None


def seconds(text):
    unit = {"h": 3600, "m": 60, "s": 1, "ms": 0.001, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}
    v = sum(float(n) * unit[u] for n, u in re.findall(r"([0-9.]+)(ms|us|µs|ns|h|m|s)", text or ""))
    return -v if (text or "").startswith("-") else v


def name(n):
    return str(n.network_address) if n.prefixlen == 32 else str(n)


def wanted():
    """{endereço: (validade em s, comentário)}. Falha se não der para ler: melhor não mexer do que apagar tudo."""
    key = open(f"{CRED}/lapi.key").read().strip()
    q = urllib.request.Request(LAPI, headers={"X-Api-Key": key, "User-Agent": "gk-ngfw-borda/1"})
    new = json.load(urllib.request.urlopen(q, timeout=60)).get("new") or []
    with open(SETTINGS) as f:                                   # gravado pelo painel: não confiável
        cfg = json.loads(f.read(1_000_000))
    if not isinstance(cfg, dict):
        raise ValueError("configuração do CrowdSec inválida")
    with open(NEVER) as f:
        lines = [x.split("#")[0].strip() for x in f]
    never = []
    for x in [x for x in lines if x] + list(cfg.get("except") or []):
        never.append(ipaddress.ip_network(str(x).strip(), strict=False))   # exceção ilegível para tudo
    out = {}

    def add(value, ttl, why):
        n = net(value)
        if n and ttl >= 60 and not any(n.overlaps(e) for e in never if e.version == 4):
            out[name(n)] = (int(min(ttl, DAY)), "gk " + re.sub(r"[^\w./: -]", "", why)[:60])

    if cfg.get("enabled") is True:
        for x in cfg.get("bans") or []:
            add(x, DAY, "bloqueio manual")
        for x in new:
            if x.get("origin") in ("crowdsec", "cscli") and x.get("type") == "ban" and not x.get("simulated"):
                add(x.get("value"), seconds(x.get("duration")), str(x.get("scenario") or ""))
    return dict(list(out.items())[:MAX])


class Router:
    """API do RouterOS: palavras com prefixo de tamanho; frase termina em palavra vazia."""
    def __init__(self):
        self.s = socket.create_connection(ROUTER, timeout=20)
        self.f = self.s.makefile("rb")

    def _read(self, n):
        b = self.f.read(n)
        if len(b) != n:
            raise ConnectionError("o roteador fechou a conexão (o endereço deste servidor está liberado no usuário e no serviço api?)")
        return b

    def _word(self):
        c = self._read(1)[0]
        for mask, flag, more in ((0x80, 0x00, 0), (0xC0, 0x80, 1), (0xE0, 0xC0, 2), (0xF0, 0xE0, 3)):
            if c & mask == flag:
                size = int.from_bytes(bytes([c & ~mask & 0xFF]) + self._read(more), "big")
                break
        else:
            size = int.from_bytes(self._read(4), "big")
        if size > 1_000_000:
            raise ConnectionError("resposta inesperada do roteador")
        return self._read(size).decode("utf-8", "replace")

    def call(self, *words):
        data = b""
        for w in words:
            b = w.encode()
            n = len(b)
            data += (bytes([n]) if n < 0x80 else (n | 0x8000).to_bytes(2, "big") if n < 0x4000 else (n | 0xC00000).to_bytes(3, "big")) + b
        self.s.sendall(data + b"\0")
        rows, error = [], None
        while True:
            reply = []
            while (w := self._word()):
                reply.append(w)
            if not reply:
                continue
            attrs = dict(w[1:].split("=", 1) for w in reply[1:] if w.startswith("=") and "=" in w[1:])
            if reply[0] == "!re":
                rows.append(attrs)
            elif reply[0] == "!trap":
                error = attrs.get("message", "erro")
            elif reply[0] == "!fatal":
                raise ConnectionError("o roteador encerrou a sessão")
            elif reply[0] == "!done":
                if error:
                    raise RuntimeError(error)
                return rows


def main():
    dry = "--conferir" in sys.argv
    want = wanted()
    password = open(f"{CRED}/router.pass").read().rstrip("\n")
    r = Router()
    r.call("/login", f"=name={USER}", f"=password={password}")
    have = {}
    for e in r.call("/ip/firewall/address-list/print", f"?list={LIST}", "=.proplist=.id,address"):
        have[e.get("address", "")] = e[".id"]
    add = [a for a in want if a not in have]
    gone = [a for a in have if a not in want]
    if not dry:
        for a in gone:
            try:
                r.call("/ip/firewall/address-list/remove", f"=.id={have[a]}")
            except RuntimeError as e:
                if "no such item" not in str(e):                # venceu entre a leitura e a remoção
                    raise
        for a in add:
            ttl, why = want[a]
            try:
                r.call("/ip/firewall/address-list/add", f"=list={LIST}", f"=address={a}", f"=timeout={ttl}s", f"=comment={why}")
            except RuntimeError as e:
                if "already have" not in str(e):
                    raise
    if dry or add or gone:
        print(f"{'conferência: ' if dry else ''}{len(want)} a bloquear, {len(add)} a incluir, {len(gone)} a retirar", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        sys.exit(f"falha: {e}")
