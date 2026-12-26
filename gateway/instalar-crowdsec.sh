#!/usr/bin/env bash
# Instala o CrowdSec sem ligá-lo (quem configura e liga é o painel, pela ação crowdsec-apply).
# O pacote registra o gateway na central do CrowdSec: ela recebe os IPs que atacaram e devolve a lista mundial.
set -euo pipefail
[ "${1:-}" = --aplicar ] || { echo "Simulação. Instalaria: crowdsec. Para executar: $0 --aplicar"; exit 0; }
AQUI=$(cd "$(dirname "$0")/../fix" && pwd); export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
P=/usr/sbin/policy-rc.d; [ -e $P ] && { echo "$P já existe; instale à mão"; exit 1; }
trap 'rm -f $P' EXIT; printf '#!/bin/sh\ncase "$1" in crowdsec*) exit 101;; esac\nexit 0\n' > $P; chmod 755 $P
apt-get install -y -qq --no-install-recommends crowdsec
chmod 600 /etc/crowdsec/*credentials.yaml
systemctl disable crowdsec
cscli collections remove crowdsecurity/nginx crowdsecurity/apache2 crowdsecurity/base-http-scenarios crowdsecurity/http-cve --force || true
cscli collections install crowdsecurity/suricata
python3 - <<'PY'
import os, subprocess
n = "gk-ngfw"
subprocess.run(["cscli", "bouncers", "delete", n], capture_output=True)
r = subprocess.run(["cscli", "--error", "-oraw", "bouncers", "add", n], check=True, capture_output=True, text=True)
k = r.stdout.strip()
if not k:
    raise SystemExit("cscli não devolveu chave do bouncer")
with os.fdopen(os.open("/etc/crowdsec/gk-bouncer.key", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(k)
PY
install -d -m 0755 /usr/local/lib/gk-ngfw-fix
install -m 0644 "$AQUI/crowdsec.py" /usr/local/lib/gk-ngfw-fix/; install -m 0644 "$AQUI"/gk-ngfw-crowdsec{.service,.timer,-sync.service} /etc/systemd/system/; systemctl daemon-reload
