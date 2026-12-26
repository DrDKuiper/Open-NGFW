#!/usr/bin/env bash
# Instala o Open-NGFW (backend Rust + GUI Next.js) neste host. Rode DEPOIS de instalar-motores.sh.
# Uso: instalar-open-ngfw.sh PACOTE.tar.gz [IP_DA_GUI]     (simula sem --aplicar no fim; com --aplicar executa)
# O pacote traz bin/open-ngfw e frontend/. Segredos (token, chave do banco, senha da GUI) são gerados AQUI e nunca exibidos.
set -euo pipefail
PKG="${1:?pacote .tar.gz}"; IP="${2:?IP da GUI}"; APLICAR=0; [ "${3:-}" = "--aplicar" ] && APLICAR=1
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
B=/opt/open-ngfw
run(){ if [ $APLICAR -eq 1 ]; then echo "+ $*"; "$@"; else echo "[simulação] $*"; fi; }
[ -f "$PKG" ] && gzip -t "$PKG" || { echo "pacote inválido"; exit 1; }
python3 -I - "$PKG" <<'PY' || { echo "pacote com caminhos ou entradas especiais suspeitos"; exit 1; }
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tf:
    for m in tf.getmembers():
        if m.name.startswith("/") or ".." in m.name.split("/"):
            raise SystemExit(f"caminho inválido: {m.name}")
        if not (m.isfile() or m.isdir()):
            raise SystemExit(f"entrada não permitida (symlink/hardlink/especial): {m.name}")
PY
python3 -I - "$IP" <<'PY' || { echo "IP inválido: $IP"; exit 1; }
import ipaddress, sys
ipaddress.ip_address(sys.argv[1])
PY
ip -br a | grep -Fq " $IP/" || ip -br a | grep -Fq "/$IP/" || { echo "IP $IP não pertence a este host"; exit 1; }
[ -S /var/run/clamav/clamd.ctl ] || echo "AVISO: clamd não encontrado (rode instalar-motores.sh antes)"
run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nodejs
if ! id ngfw >/dev/null 2>&1; then run useradd --system --home-dir "$B" --shell /usr/sbin/nologin --groups clamav ngfw; fi
run usermod -aG clamav ngfw
# $B e $B/run são do root: quem é dono da pasta troca os .env, que alimentam os serviços; o ngfw só grava em data, logs e engines
run install -d -o root -g ngfw -m 0750 "$B" "$B/run"
run install -d -o ngfw -g ngfw -m 0750 "$B/run/data" "$B/run/logs" "$B/run/engines"
run tar xzf "$PKG" -C "$B" --no-same-owner --no-same-permissions
run chown -R root:root "$B/bin" "$B/frontend"
run chown -R ngfw:ngfw "$B/frontend/.next"
run chmod 0755 "$B/bin/open-ngfw"
[ $APLICAR -eq 1 ] || { echo "Simulação concluída. Acrescente --aplicar como 3º argumento."; exit 0; }
rnd(){ openssl rand -hex "$1"; }
if [ ! -f $B/run/.env ]; then
  (umask 077
   TOK=$(rnd 32); KEY=$(rnd 32); PW=$(rnd 12)
   cat > $B/run/.env <<EOF
OPEN_NGFW_API_TOKEN=$TOK
SQLCIPHER_PASSPHRASE=$KEY
OPEN_NGFW_DB_RAW_KEY=1
OPEN_NGFW_BIND=127.0.0.1:3000
OPEN_NGFW_DB_PATH=$B/run/data/open_ngfw.db
OPEN_NGFW_CORS_ORIGINS=http://127.0.0.1:8091,http://$IP:8091
OPEN_NGFW_INIT_MODE=dry-run
OPEN_NGFW_ALLOW_HOST_NETWORK_CHANGES=no
OPEN_NGFW_LISTS_DIR=/var/lib/open-ngfw/lists/ut1
OPEN_NGFW_CLAMD_SOCKET=/var/run/clamav/clamd.ctl
RUST_LOG=info
EOF
   cat > $B/run/frontend.env <<EOF
OPEN_NGFW_API_TOKEN=$TOK
OPEN_NGFW_BACKEND_URL=http://127.0.0.1:3000
OPEN_NGFW_UI_USER=ngfw-admin
OPEN_NGFW_UI_PASSWORD=$PW
EOF
   printf 'usuario=ngfw-admin\nsenha=%s\n' "$PW" > $B/run/ui.cred)
  chown root:ngfw $B/run/.env $B/run/frontend.env; chmod 0640 $B/run/.env $B/run/frontend.env; chmod 0600 $B/run/ui.cred
fi
cat > /etc/systemd/system/ngfw-backend.service <<EOF
[Unit]
Description=Open-NGFW backend
After=network-online.target clamav-daemon.service
Wants=network-online.target
[Service]
User=ngfw
Group=ngfw
SupplementaryGroups=clamav
WorkingDirectory=$B/run
EnvironmentFile=$B/run/.env
ExecStart=$B/bin/open-ngfw
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$B/run/data $B/run/logs $B/run/engines
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
MemoryMax=1G
TasksMax=512
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/ngfw-frontend.service <<EOF
[Unit]
Description=Open-NGFW GUI (Next.js)
After=ngfw-backend.service
Wants=ngfw-backend.service
[Service]
User=ngfw
Group=ngfw
WorkingDirectory=$B/frontend
EnvironmentFile=$B/run/frontend.env
Environment=NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
ExecStart=/usr/bin/node node_modules/next/dist/bin/next start -H $IP -p 8091
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$B/frontend/.next
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=yes
MemoryMax=1G
TasksMax=512
[Install]
WantedBy=multi-user.target
EOF
# o gk-ngfw-engines lê os arquivos gerados pela API
if [ -d /var/lib/open-ngfw/engines ] && [ ! -L /var/lib/open-ngfw/engines ]; then rmdir /var/lib/open-ngfw/engines || true; fi
ln -sfn "$B/run/engines" /var/lib/open-ngfw/engines
systemctl daemon-reload; systemctl enable --now ngfw-backend ngfw-frontend
echo "Instalado. Credenciais da GUI em $B/run/ui.cred (somente root)."
