#!/usr/bin/env bash
# Instala o gk-ngfw-fix (correções que o painel pode pedir). SIMULA por padrão; --aplicar executa.
# Não aplica nenhuma correção: só deixa o mecanismo pronto e faz a primeira verificação.
set -euo pipefail
APLICAR=0; [ "${1:-}" = "--aplicar" ] && APLICAR=1
AQUI=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
id ngfw >/dev/null 2>&1 || { echo "usuário ngfw não existe (instale o Open-NGFW antes)"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; eval "$@"; else echo "[simulação] $*"; fi; }
[ $APLICAR -eq 1 ] || echo "== SIMULAÇÃO (nada será alterado). Para executar: $0 --aplicar"
run "install -d -m 0755 /usr/local/lib/gk-ngfw-fix"
run "install -m 0755 '$AQUI/conntrack-ro' /usr/local/lib/gk-ngfw-fix/conntrack-ro"
run "install -m 0644 '$AQUI'/gk-ngfw-conntrack-snapshot.{service,timer} /usr/local/lib/gk-ngfw-fix/"
run "install -m 0755 '$AQUI/gk-ngfw-fix' /usr/local/sbin/gk-ngfw-fix"
run "install -m 0644 '$AQUI'/{net,firewall,gklib,agent,routing,vpn,dnsnet,av,ids,geo,crowdsec,ruleextra,quarantine,notify,antidoh,qos}.py /usr/local/lib/gk-ngfw-fix/"
run "install -d -m 0770 -o root -g ngfw /var/lib/gk-ngfw-fix/settings"
run "install -m 0644 '$AQUI/gk-ngfw-net-rollback.service' '$AQUI/gk-ngfw-firewall.service' '$AQUI/gk-ngfw-agent.service' '$AQUI/gk-ngfw-notify.service' '$AQUI/gk-ngfw-notify.timer' /etc/systemd/system/"
run "install -d -m 0750 -o root -g ngfw /var/lib/gk-ngfw-fix"
run "install -d -m 0770 -o root -g ngfw /var/lib/gk-ngfw-fix/requests"
run "install -m 0644 '$AQUI'/gk-ngfw-fix.{service,path} '$AQUI'/gk-ngfw-fix-check.{service,timer} '$AQUI'/gk-ngfw-geoip-update.{service,timer} /etc/systemd/system/"
run "install -m 0755 '$AQUI/gk-ngfw-tls' /usr/local/sbin/gk-ngfw-tls"
run "install -m 0644 '$AQUI'/gk-ngfw-tls.{service,timer} /etc/systemd/system/"
run "install -d -m 0755 /etc/systemd/system/ngfw-frontend.service.d"
# HTTPS: gk-server.js no lugar do "next start" (o -H continua sendo o IP do painel, lido por net.py e firewall.py)
run "install -m 0644 '$AQUI/../frontend-src/frontend/gk-server.js' /opt/open-ngfw/frontend/gk-server.js"
run "sed -i 's#node_modules/next/dist/bin/next start#gk-server.js#' /etc/systemd/system/ngfw-frontend.service"
run "install -m 0644 '$AQUI/ngfw-frontend-tls.conf' /etc/systemd/system/ngfw-frontend.service.d/gk-tls.conf"
run "/usr/local/sbin/gk-ngfw-tls"
command -v ufw >/dev/null && run "ufw allow from 10.0.0.0/16 to any port 443 proto tcp comment 'painel GateKeeper HTTPS'"
run "install -m 0644 '$AQUI/ngfw-frontend-fix.conf' /etc/systemd/system/ngfw-frontend.service.d/gk-fix.conf"
run "systemctl daemon-reload"
run "systemctl enable --now gk-ngfw-fix.path gk-ngfw-fix-check.timer gk-ngfw-geoip-update.timer gk-ngfw-tls.timer gk-ngfw-agent.service"
run "systemctl restart gk-ngfw-agent"
run "systemctl enable gk-ngfw-net-rollback.service"
[ -f /var/lib/gk-ngfw-geoip/dbip-country-lite.mmdb ] || run "/usr/local/sbin/gk-ngfw-fix fix geoip-update >/dev/null || true"
run "/usr/local/sbin/gk-ngfw-fix check >/dev/null"
echo "O ngfw-frontend precisa ser reiniciado para enxergar a pasta de pedidos: systemctl restart ngfw-frontend"
