#!/usr/bin/env bash
# Instala o Squid (proxy explícito) e prepara o log que o painel lê. SIMULA por padrão; --aplicar executa.
# Não liga o proxy: isso é o botão "Aplicar e ligar" do painel (gk-ngfw-fix proxy-apply).
set -euo pipefail
APLICAR=0; [ "${1:-}" = "--aplicar" ] && APLICAR=1
AQUI=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
id ngfw >/dev/null 2>&1 || { echo "usuário ngfw não existe (instale o Open-NGFW antes)"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; eval "$@"; else echo "[simulação] $*"; fi; }
[ $APLICAR -eq 1 ] || echo "== SIMULAÇÃO (nada será alterado). Para executar: $0 --aplicar"
if ! command -v squid >/dev/null; then
  run "DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y -qq squid"
  run "systemctl disable --now squid"
fi
# pasta própria: o squid (usuário proxy) grava, o grupo ngfw (painel) só lê
run "install -d -m 2750 -o proxy -g ngfw /var/log/squid/gk"
run "install -m 0644 '$AQUI/logrotate-gk-ngfw-proxy' /etc/logrotate.d/gk-ngfw-proxy"
# o perfil AppArmor do pacote só cobre arquivos direto em /var/log/squid/
if [ -f /etc/apparmor.d/usr.sbin.squid ]; then
  run "grep -q '/var/log/squid/gk/' /etc/apparmor.d/local/usr.sbin.squid 2>/dev/null || printf '/var/log/squid/gk/ rw,\n/var/log/squid/gk/* rw,\n' >> /etc/apparmor.d/local/usr.sbin.squid"
  run "apparmor_parser -r /etc/apparmor.d/usr.sbin.squid"
fi
