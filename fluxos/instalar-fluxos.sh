#!/usr/bin/env bash
# Coletor de fluxos IPFIX do roteador de borda (10.0.0.254): UDP 4739, só dele. SIMULA por padrão; --aplicar executa.
# Desfazer: --remover (a tabela gk.flows fica). No RouterOS, quem envia é configurado pelo responsável:
#   /ip traffic-flow set enabled=yes
#   /ip traffic-flow target add dst-address=10.0.0.1 port=4739 version=ipfix
set -euo pipefail
APLICAR=0; REMOVER=0
for a in "$@"; do case $a in --aplicar) APLICAR=1 ;; --remover) REMOVER=1 ;; *) echo "opção desconhecida: $a"; exit 1 ;; esac; done
AQUI=$(cd "$(dirname "$0")" && pwd)
ORIGEM=${GK_FLOW_FROM:-10.0.0.254}
[[ $ORIGEM =~ ^[0-9.]{7,15}$ ]] || { echo "GK_FLOW_FROM inválido"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; eval "$@"; else echo "[simulação] $*"; fi; }
extra() { python3 -I -c 'import sys;sys.path.insert(0,"/usr/local/lib/gk-ngfw-fix");import gklib;gklib.ext_set("fluxos",[f"ip saddr {sys.argv[2]} udp dport 4739 counter accept"] if sys.argv[1]=="on" else [],[])' "$@"; }

if [ $REMOVER -eq 1 ]; then
  run "systemctl disable --now gk-ngfw-fluxos gk-ngfw-nfcapd || true"
  run "ufw delete allow from $ORIGEM to any port 4739 proto udp || true"
  run "extra off"
  exit 0
fi
command -v nfdump >/dev/null || run "DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq --no-install-recommends nfdump"
run "systemctl disable --now nfdump.service 2>/dev/null || true"           # o coletor padrão do pacote escuta para qualquer um
run "CLICKHOUSE_PASSWORD=\$(cat /etc/gk-ngfw-logs/admin.key) clickhouse-client --host 127.0.0.1 --multiquery < '$AQUI/schema.sql'"
run "CLICKHOUSE_PASSWORD=\$(cat /etc/gk-ngfw-logs/admin.key) clickhouse-client --host 127.0.0.1 --multiquery < '$AQUI/caminhos.sql'"
if [ $APLICAR -eq 1 ] && [ "$(CLICKHOUSE_PASSWORD=$(cat /etc/gk-ngfw-logs/admin.key) clickhouse-client --host 127.0.0.1 -q 'SELECT count() FROM gk.paths')" -lt 50 ]; then
  run "CLICKHOUSE_PASSWORD=\$(cat /etc/gk-ngfw-logs/admin.key) clickhouse-client --host 127.0.0.1 --multiquery < '$AQUI/caminhos-historico.sql'"
fi
run "install -d -m 0755 /usr/local/lib/gk-ngfw-fluxos"
run "install -m 0644 '$AQUI/ingest.py' /usr/local/lib/gk-ngfw-fluxos/"
run "install -m 0644 '$AQUI/gk-ngfw-nfcapd.service' '$AQUI/gk-ngfw-fluxos.service' /etc/systemd/system/"
run "systemctl daemon-reload"
run "systemctl enable -q gk-ngfw-nfcapd gk-ngfw-fluxos"
run "systemctl restart gk-ngfw-nfcapd gk-ngfw-fluxos"
run "ufw allow from $ORIGEM to any port 4739 proto udp comment 'fluxos IPFIX'"
run "extra on $ORIGEM"
