#!/usr/bin/env bash
# Banco dos logs (ClickHouse, só em 127.0.0.1) e o serviço que grava nele. SIMULA por padrão; --aplicar executa.
# As senhas são geradas aqui, ficam em /etc/gk-ngfw-logs e nunca aparecem na tela.
set -euo pipefail
APLICAR=0; [ "${1:-}" = "--aplicar" ] && APLICAR=1
AQUI=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
id ngfw >/dev/null 2>&1 || { echo "usuário ngfw não encontrado (rode instalar-open-ngfw.sh antes)"; exit 1; }
grep -qm1 sse4_2 /proc/cpuinfo || { echo "processador sem SSE 4.2: o ClickHouse não roda aqui"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; eval "$@"; else echo "[simulação] $*"; fi; }
if ! command -v clickhouse-server >/dev/null; then
  run "curl -fsSL https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key | gpg --dearmor --yes -o /usr/share/keyrings/clickhouse-keyring.gpg"
  run "echo 'deb [signed-by=/usr/share/keyrings/clickhouse-keyring.gpg arch=amd64] https://packages.clickhouse.com/deb lts main' > /etc/apt/sources.list.d/clickhouse.list"
  run "apt-get update -qq"
  run "DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq --no-install-recommends clickhouse-server clickhouse-client"
fi
run "install -d -m 0750 -o root -g ngfw /etc/gk-ngfw-logs"
chaves() {
  umask 077
  for u in admin ingest read; do [ -s /etc/gk-ngfw-logs/$u.key ] || openssl rand -hex 24 > /etc/gk-ngfw-logs/$u.key; done
  chown root:root /etc/gk-ngfw-logs/ingest.key; chmod 0600 /etc/gk-ngfw-logs/ingest.key
  chgrp ngfw /etc/gk-ngfw-logs/read.key; chmod 0640 /etc/gk-ngfw-logs/read.key
  h() { tr -d '\n' < /etc/gk-ngfw-logs/$1.key | sha256sum | cut -d' ' -f1; }
  local rede='<networks><ip>127.0.0.1</ip></networks><quota>default</quota>'
  cat > /etc/clickhouse-server/users.d/gk.xml <<X
<clickhouse>
  <profiles>
    <gk_read><readonly>1</readonly><max_execution_time>15</max_execution_time><max_memory_usage>500000000</max_memory_usage><max_threads>4</max_threads><output_format_json_quote_64bit_integers>0</output_format_json_quote_64bit_integers></gk_read>
    <gk_ingest><max_memory_usage>500000000</max_memory_usage><max_threads>2</max_threads></gk_ingest>
  </profiles>
  <users>
    <default replace="1"><password_sha256_hex>$(h admin)</password_sha256_hex>$rede<profile>default</profile></default>
    <gk_ingest><password_sha256_hex>$(h ingest)</password_sha256_hex>$rede<profile>gk_ingest</profile><grants><query>GRANT SELECT, INSERT, ALTER DELETE ON gk.*</query><query>GRANT SELECT ON system.parts</query></grants></gk_ingest>
    <gk_read><password_sha256_hex>$(h read)</password_sha256_hex>$rede<profile>gk_read</profile><grants><query>GRANT SELECT ON gk.*</query><query>GRANT SELECT ON system.parts</query></grants></gk_read>
  </users>
</clickhouse>
X
  chown clickhouse:clickhouse /etc/clickhouse-server/users.d/gk.xml; chmod 0600 /etc/clickhouse-server/users.d/gk.xml
  # o instalador do pacote pode deixar uma senha própria para o usuário default
  rm -f /etc/clickhouse-server/users.d/default-password.xml
}
run chaves
run "install -m 0644 -o clickhouse -g clickhouse '$AQUI/clickhouse/gk-config.xml' /etc/clickhouse-server/config.d/gk.xml"
run "install -d -m 0755 /etc/systemd/system/clickhouse-server.service.d"
run "printf '[Service]\nMemoryMax=2G\nCPUWeight=50\nNice=5\n' > /etc/systemd/system/clickhouse-server.service.d/gk.conf"
run "systemctl daemon-reload"
run "systemctl enable -q clickhouse-server"
run "systemctl restart clickhouse-server"
esquema() {
  for _ in $(seq 30); do curl -sf http://127.0.0.1:8123/ping >/dev/null && break; sleep 1; done
  CLICKHOUSE_PASSWORD=$(cat /etc/gk-ngfw-logs/admin.key) clickhouse-client --host 127.0.0.1 --multiquery < "$AQUI/clickhouse/schema.sql"
}
run esquema
run "install -d -m 0755 /usr/local/lib/gk-ngfw-logs"
run "install -m 0644 '$AQUI/gk-log-ingest.js' '$AQUI/../frontend-src/frontend/lib/log-parse.js' /usr/local/lib/gk-ngfw-logs/"
run "install -m 0644 '$AQUI/gk-ngfw-log-ingest.service' /etc/systemd/system/"
run "systemctl daemon-reload"
run "systemctl enable -q gk-ngfw-log-ingest"
run "systemctl restart gk-ngfw-log-ingest"
