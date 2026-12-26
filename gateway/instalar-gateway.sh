#!/usr/bin/env bash
# Prepara um host Ubuntu NOVO para ser o gateway Open-NGFW. SIMULA por padrão; só altera com --aplicar.
# NÃO liga o roteamento de produção, NÃO carrega regras de firewall e NÃO inicia o Open-NGFW: deixa tudo pronto para a console.
set -euo pipefail
APLICAR=0; [ "${1:-}" = "--aplicar" ] && APLICAR=1
AQUI=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; eval "$@"; else echo "[simulação] $*"; fi; }
[ $APLICAR -eq 1 ] || echo "== SIMULAÇÃO (nada será alterado). Para executar: $0 --aplicar"
n=$(ls /sys/class/net | grep -v -E '^(lo|docker|veth|br-|virbr|dummy|gre|gretap|erspan|sit|tunl|ip6)' | wc -l)
[ "$n" -ge 2 ] || { echo "ERRO: só $n interface. Um gateway precisa de WAN e LAN (2 placas)."; exit 1; }
[ -f "$AQUI/gateway/apply.env.example" ] || { echo "ERRO: rode a partir do pacote completo"; exit 1; }

run "apt-get update"
run "apt-get install -y nftables conntrack docker.io docker-compose-v2 suricata lldpd snmp ethtool dnsutils curl python3"
run "install -d -m 0750 /etc/gk-ngfw /var/lib/gk-ngfw /opt/gk-ngfw"
run "install -m 0755 '$AQUI/gateway/gk-ngfw-apply' /usr/local/sbin/gk-ngfw-apply"
run "install -m 0755 '$AQUI/gateway/check-host.sh' /usr/local/sbin/gk-ngfw-check"
run "[ -f /etc/gk-ngfw/apply.env ] || install -m 0600 '$AQUI/gateway/apply.env.example' /etc/gk-ngfw/apply.env"
# segredos gerados AQUI e nunca exibidos
run "[ -f /etc/gk-ngfw/api.token ] || (umask 077; openssl rand -hex 32 > /etc/gk-ngfw/api.token)"
run "install -m 0644 '$AQUI/systemd/gk-ngfw-rules.service' /etc/systemd/system/gk-ngfw-rules.service"
run "systemctl daemon-reload"
# o serviço só é HABILITADO (carrega o ruleset confirmado no boot); ele não existe até o primeiro 'confirm'
run "systemctl enable gk-ngfw-rules.service"
# IMPORTANTE: o sysctl de roteador é instalado mas NÃO ativado. Ativar só na hora de rotear (fase 3).
run "install -m 0644 '$AQUI/gateway/90-gk-ngfw-gateway.conf' /etc/sysctl.d/90-gk-ngfw-gateway.conf.disabled"
echo
echo "Pronto para: copiar o Open-NGFW (sem .env/data/node_modules), criar o .env a partir de .env.gateway.example,"
echo "docker compose -f docker-compose.yml -f docker-compose.gateway.yml up -d open-ngfw (ver LEIA-ME §3)."
echo "Roteamento: mv /etc/sysctl.d/90-gk-ngfw-gateway.conf.disabled /etc/sysctl.d/90-gk-ngfw-gateway.conf && sysctl --system  (só na fase 3)"
