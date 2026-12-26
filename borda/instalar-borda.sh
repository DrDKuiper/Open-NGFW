#!/usr/bin/env bash
# Envio de bloqueios ao roteador de borda. SIMULA por padrão; --aplicar executa; --remover desfaz (a lista no roteador
# vence sozinha em até 24 h). Não grava nada no roteador enquanto não houver senha (definir-senha.sh).
set -euo pipefail
APLICAR=0; REMOVER=0
for a in "$@"; do case $a in --aplicar) APLICAR=1 ;; --remover) REMOVER=1 ;; *) echo "opção desconhecida: $a"; exit 1 ;; esac; done
AQUI=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; eval "$@"; else echo "[simulação] $*"; fi; }

if [ $REMOVER -eq 1 ]; then
  run "systemctl disable --now gk-ngfw-borda.timer || true"
  run "cscli bouncers delete gk-borda || true"
  run "rm -f /etc/gk-ngfw-borda/router.pass /etc/gk-ngfw-borda/lapi.key"
  exit 0
fi
run "install -d -m 0755 /usr/local/lib/gk-ngfw-borda /etc/gk-ngfw-borda"
run "install -m 0644 '$AQUI/feed.py' /usr/local/lib/gk-ngfw-borda/"
[ -e /etc/gk-ngfw-borda/nunca.txt ] || run "install -m 0644 '$AQUI/nunca.txt' /etc/gk-ngfw-borda/"
if [ ! -s /etc/gk-ngfw-borda/lapi.key ]; then       # chave própria na API local do CrowdSec, sem aparecer na tela
  run "(umask 077; cscli bouncers add gk-borda -o raw > /etc/gk-ngfw-borda/lapi.key)"
fi
run "install -m 0644 '$AQUI/gk-ngfw-borda.service' '$AQUI/gk-ngfw-borda.timer' /etc/systemd/system/"
run "systemctl daemon-reload"
run "systemctl enable --now gk-ngfw-borda.timer"
