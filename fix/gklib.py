"""Peças comuns dos ajudantes privilegiados (rede, VPN, DNS, rotas): leitura de configuração do painel, API local e
regras extras do firewall. Tudo que vem do painel é tratado como entrada não confiável."""
import fcntl, grp, ipaddress, json, os, re, signal, stat, subprocess, sys, time, urllib.request

STATE = os.environ.get("GK_FIX_STATE", "/var/lib/gk-ngfw-fix")
EXT = f"{STATE}/nft.d"
ENV = "/opt/open-ngfw/run/frontend.env"


def die(msg):
    print(msg)
    sys.exit(1)


def run(*cmd, stdin=None, timeout=60):
    try:
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return 127, "", str(e)


def write(path, text, mode=0o600, group=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{os.urandom(4).hex()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            # pelo descritor, nunca pelo caminho: em pasta gravável pelo ngfw o nome poderia virar um link para outro arquivo
            os.fchmod(f.fileno(), mode)
            if group:
                os.fchown(f.fileno(), 0, grp.getgrnam(group).gr_gid)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def limited(cmd, secs):
    """Etapa auxiliar com prazo: passou do tempo, encerra o comando e os filhos dele. A saída não interessa a quem chama."""
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        return p.wait(secs)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        return 124


def hold(f, secs, force=False):
    """Trava exclusiva com prazo. force: quem desfaz segue mesmo sem a trava, porque a proteção não pode esperar para sempre."""
    end = time.monotonic() + secs
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= end:
                if force:
                    print("A operação anterior não terminou no prazo; continuando assim mesmo.")
                    return
                die("Outra operação ainda está em andamento. Tente de novo em instantes.")
        time.sleep(0.2)


def plain(v):
    """Texto de um endereço vindo do painel. Recusa a zona do IPv6 ("fe80::1%x"): o ipaddress aceita qualquer coisa depois do
    "%", inclusive aspas e quebra de linha, e esse texto iria para arquivos de configuração lidos como root."""
    s = str(v).strip()
    if "%" in s:
        raise ValueError("zona de IPv6 não permitida")
    return s


def settings(name, default=None):
    """settings/<name>.json gravado pelo painel."""
    try:
        fd = os.open(f"{STATE}/settings/{name}.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return default if default is not None else {}
    except OSError:
        die(f"Configuração {name} recusada.")
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1_000_000:
            die(f"Configuração {name} recusada.")
        try:
            return json.load(f)
        except ValueError:
            die(f"Configuração {name} inválida (JSON malformado).")


def api(path, method="GET", body=None):
    env = {}
    for l in open(ENV):
        m = re.match(r"^([A-Z_]+)=(.*)$", l.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    url = env.get("OPEN_NGFW_BACKEND_URL", "http://127.0.0.1:3000").rstrip("/")
    if not re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?$", url):
        die("backend fora do loopback recusado")
    headers = {"Authorization": "Bearer " + env.get("OPEN_NGFW_API_TOKEN", "")}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url + "/api" + path, data=data, headers=headers, method=method)
    try:
        raw = urllib.request.urlopen(req, timeout=20).read()
        return json.loads(raw) if raw else None
    except Exception:
        die("Não foi possível ler os dados do Open-NGFW (o backend está rodando?).")


def mgmt():
    """(placa, ip) em que o painel atende."""
    listen = ""
    for p in ("/etc/systemd/system/ngfw-frontend.service.d/gk-listen.conf", "/etc/systemd/system/ngfw-frontend.service"):
        m = os.path.exists(p) and re.search(r"^ExecStart=.* -H (\S+)(?:\s|$)", open(p).read(), re.M)
        if m:
            listen = m.group(1)
            break
    for a in json.loads(run("ip", "-j", "-4", "addr")[1] or "[]"):
        if any(i.get("local") == listen for i in a.get("addr_info", [])):
            return a["ifname"], listen
    die("Não identifiquei a placa de gerência.")


def wan():
    """placa da rota padrão (suporta rota ECMP com nexthops)."""
    r = json.loads(run("ip", "-j", "route", "show", "default")[1] or "[]")
    if not r:
        return None
    best = min(r, key=lambda x: x.get("metric", 0))
    if best.get("dev"):
        return best.get("dev")
    for nh in best.get("nexthops") or []:
        if nh.get("dev"):
            return nh.get("dev")
    return None


def connected():
    out = []
    for a in json.loads(run("ip", "-j", "-4", "addr")[1] or "[]"):
        if a["ifname"] != "lo":
            out += [(a["ifname"], ipaddress.ip_interface(f'{i["local"]}/{i["prefixlen"]}')) for i in a.get("addr_info", [])]
    return out


# ---- regras extras (VPN, DNS…): ficam em cadeias próprias da tabela do firewall, para mudar sem recarregar o resto
CHAINS = {"in": "gk_ext_in", "fwd": "gk_ext_fwd"}


def ext_rules():
    got = {"in": [], "fwd": []}
    if os.path.isdir(EXT):
        for f in sorted(os.listdir(EXT)):
            if f.endswith(".json"):
                d = json.load(open(f"{EXT}/{f}"))
                for k in got:
                    got[k] += d.get(k, [])
    return got


def ext_set(name, inp, fwd):
    path = f"{EXT}/{name}.json"
    prev = open(path).read() if os.path.exists(path) else None
    if inp or fwd:
        write(path, json.dumps({"in": inp, "fwd": fwd}))
    elif os.path.exists(path):
        os.remove(path)
    try:
        ext_load()
    except SystemExit:
        if prev is None:
            if os.path.exists(path):
                os.remove(path)
        else:
            write(path, prev)
        raise


def ext_load():
    if run("nft", "list", "table", "inet", "open_ngfw")[0]:
        return                                              # firewall desligado: valem só as portas do UFW
    text = ""
    for k, c in CHAINS.items():
        text += f"add chain inet open_ngfw {c}\nflush chain inet open_ngfw {c}\n" + "".join(f"add rule inet open_ngfw {c} {r}\n" for r in ext_rules()[k])
    rc, _, err = run("nft", "-f", "-", stdin=text)
    if rc:
        die("O firewall recusou as regras extras: " + err[:200])


def ufw(ports, on, src="any", note="GateKeeper", dst="any"):
    for p in ports:
        port, proto = p.split("/")
        base = ["from", src, "to", dst, "port", port, "proto", proto]
        run("ufw", "allow", *base, "comment", note) if on else run("ufw", "delete", "allow", *base)
