#!/usr/bin/env bash
# Grava a senha do usuário do roteador (só root lê). Rode num terminal seu; a senha não aparece na tela.
set -euo pipefail
[ "$(id -u)" = 0 ] && [ -t 0 ] || { echo "rode como root, num terminal interativo"; exit 1; }
IFS= read -rsp "Senha do usuário waf no 10.0.0.254: " s; echo
[ -n "$s" ] || { echo "vazia; nada gravado"; exit 1; }
install -d -m 0755 /etc/gk-ngfw-borda
(umask 077; printf '%s\n' "$s" > /etc/gk-ngfw-borda/router.pass)
echo "Gravada. O envio roda em até 1 minuto; veja: journalctl -u gk-ngfw-borda -n 5"
