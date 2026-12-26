#!/usr/bin/env bash
# Registro de conexões do firewall (ulogd2) e do painel. SIMULA por padrão; --aplicar executa.
set -euo pipefail
APLICAR=0; [ "${1:-}" = "--aplicar" ] && APLICAR=1
AQUI=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
id ngfw >/dev/null 2>&1 || { echo "usuário ngfw não encontrado (rode instalar-open-ngfw.sh antes)"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; eval "$@"; else echo "[simulação] $*"; fi; }
[ -x /usr/sbin/ulogd ] || run "DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y -qq ulogd2 ulogd2-json"
run "install -d -m 2750 -o ulog -g ngfw /var/log/gk-firewall"
run "install -d -m 0750 -o ngfw -g ngfw /var/log/gk-panel"
run "install -m 0644 '$AQUI/ulogd.conf' /etc/ulogd.conf"
run "install -d -m 0755 /etc/systemd/system/ulogd2.service.d"
run "printf '[Service]\nUMask=0027\nRestart=on-failure\n' > /etc/systemd/system/ulogd2.service.d/gk.conf"
run "install -m 0644 '$AQUI/logrotate-gk' /etc/logrotate.d/gk-ngfw-logs"
run "install -m 0644 '$AQUI'/../engines/logrotate-suricata /etc/logrotate.d/suricata"
run "install -m 0644 '$AQUI'/../engines/gk-ngfw-logrotate.{service,timer} /etc/systemd/system/"
run "install -d -m 0750 -o ngfw -g ngfw /var/lib/gk-ngfw-reports"
run "install -d -m 0755 /usr/local/lib/gk-ngfw-fix"
run "install -m 0644 '$AQUI/report.py' /usr/local/lib/gk-ngfw-fix/report.py"
run "install -m 0644 '$AQUI'/gk-ngfw-report.{service,timer} /etc/systemd/system/"
run "systemctl daemon-reload"
run "systemctl enable -q --now gk-ngfw-logrotate.timer gk-ngfw-report.timer ulogd2"
run "systemctl restart ulogd2"
