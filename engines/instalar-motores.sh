#!/usr/bin/env bash
# Instalador dos motores do gateway Open-NGFW: Suricata (IPS), Unbound (DNS/filtro web) e ClamAV (antivírus).
# Valida o host, instala os pacotes, baixa os dados (regras ET Open, assinaturas ClamAV, lista UT1) e TESTA cada motor.
#   ./instalar-motores.sh                 simula (padrão): só mostra o plano e roda as validações de leitura
#   ./instalar-motores.sh --aplicar       executa
#   --sem-dados                           não baixa regras/assinaturas/lista
#   --lista-ut1 ARQ.tar.gz                usa um arquivo local em vez de baixar a lista UT1
# Não liga IPS inline, não mexe em rotas/firewall e não configura o Unbound para a LAN (isso é do painel e do gk-ngfw-engines).
set -uo pipefail
APLICAR=0; DADOS=1; UT1_LOCAL=""
while [ $# -gt 0 ]; do case "$1" in
  --aplicar) APLICAR=1;; --sem-dados) DADOS=0;; --lista-ut1) UT1_LOCAL="${2:-}"; shift;;
  *) echo "opção desconhecida: $1"; exit 2;; esac; shift; done
AQUI=$(cd "$(dirname "$0")" && pwd)
LISTAS=/var/lib/open-ngfw/lists/ut1
UT1_URLS=("https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz" "https://heimdall2.ut-capitole.fr/blacklists/download/blacklists.tar.gz")
FALHAS=0; AVISOS=0
ok(){ printf '  [ok]    %s\n' "$*"; }
warn(){ printf '  [aviso] %s\n' "$*"; AVISOS=$((AVISOS+1)); }
fail(){ printf '  [FALHA] %s\n' "$*"; FALHAS=$((FALHAS+1)); }
fase(){ printf '\n== %s\n' "$*"; }
run(){ if [ $APLICAR -eq 1 ]; then echo "  + $*"; eval "$@"; else echo "  [simulação] $*"; fi; }
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
[ $APLICAR -eq 1 ] && echo "== EXECUTANDO (--aplicar)" || echo "== SIMULAÇÃO: nada será alterado. Para executar: $0 --aplicar"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a

fase "1/6 Validação do host"
. /etc/os-release; case "${ID:-}" in ubuntu|debian) ok "SO: $PRETTY_NAME";; *) fail "SO não suportado: ${PRETTY_NAME:-?} (use Ubuntu/Debian)";; esac
ram=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo); [ "$ram" -ge 3500 ] && ok "RAM: ${ram} MB" || fail "RAM ${ram} MB: o mínimo para Suricata+ClamAV é ~4 GB"
livre=$(df -Pm /var | awk 'NR==2{print $4}'); [ "$livre" -ge 6000 ] && ok "Disco livre em /var: ${livre} MB" || fail "Disco livre ${livre} MB (< 6000 MB)"
nic=$(ls /sys/class/net | grep -Ev '^(lo|docker|veth|br-|virbr|dummy)' | wc -l); ok "Interfaces: $nic (o gateway final precisa de 2: WAN e LAN)"; [ "$nic" -ge 2 ] || warn "só 1 interface: serve para validar os motores, não para rotear"
if ss -lntu 2>/dev/null | awk '{print $5}' | grep -E '(^|:)53$' | grep -Ev '^(127\.|\[::1\]|::1)' | grep -q .; then warn "algo já escuta a porta 53 fora do loopback"; else ok "porta 53 livre fora do loopback"; fi
apt_ok=0; for t in 1 2 3; do curl -fsS -m 15 -r 0-0 -o /dev/null "http://archive.ubuntu.com/ubuntu/dists/${VERSION_CODENAME:-noble}/Release" 2>/dev/null && { apt_ok=1; break; }; sleep 2; done
if [ $apt_ok = 1 ]; then ok "acesso aos repositórios apt"; else warn "não consegui checar o mirror do apt (o apt-get install dirá se há problema)"; fi
if [ $DADOS -eq 1 ]; then
  [ -n "$UT1_LOCAL" ] && { [ -f "$UT1_LOCAL" ] && ok "lista UT1 local: $UT1_LOCAL" || fail "arquivo não existe: $UT1_LOCAL"; } || {
    curl -fsS -m 15 -o /dev/null -I "${UT1_URLS[0]}" 2>/dev/null && ok "acesso à lista UT1" || warn "sem acesso à lista UT1 (use --lista-ut1)"; }
fi
if [ $FALHAS -gt 0 ]; then echo; echo "Validação falhou ($FALHAS). Nada foi instalado."; exit 1; fi
[ $APLICAR -eq 1 ] || { fase "Plano"; echo "  apt: suricata unbound clamav-daemon clamav-freshclam dnsutils curl"; echo "  dados: suricata-update (ET Open), freshclam, lista UT1 em $LISTAS"; echo "  testes: suricata -T, unbound-checkconf + consulta DNS de bloqueio, EICAR no clamd"; echo; echo "Para executar: $0 --aplicar"; exit 0; }

fase "2/6 Pacotes"
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq suricata unbound clamav-daemon clamav-freshclam dnsutils curl ca-certificates >/dev/null 2>&1 \
  && ok "pacotes instalados" || { fail "apt-get install falhou (veja: apt-get install -y suricata unbound clamav-daemon clamav-freshclam)"; exit 1; }
# o Suricata só sobe depois que o gk-ngfw-engines aplicar a configuração do painel
systemctl disable --now suricata >/dev/null 2>&1; systemctl reset-failed suricata >/dev/null 2>&1; ok "suricata parado e desabilitado até a configuração do painel"
install -d -m 0750 /var/lib/open-ngfw/engines /var/lib/gk-ngfw
install -m 0755 "$AQUI/gk-ngfw-engines" /usr/local/sbin/gk-ngfw-engines && ok "gk-ngfw-engines instalado"

fase "3/6 ClamAV"
cp -p /etc/clamav/clamd.conf /etc/clamav/clamd.conf.pre-open-ngfw 2>/dev/null
setk(){ if grep -qE "^$1 " /etc/clamav/clamd.conf; then sed -i -E "s|^$1 .*|$1 $2|" /etc/clamav/clamd.conf; else echo "$1 $2" >> /etc/clamav/clamd.conf; fi; }
setk LocalSocketMode 660; setk StreamMaxLength 25M
# no Ubuntu o socket é criado pelo systemd (socket activation) e ignora o clamd.conf
install -d /etc/systemd/system/clamav-daemon.socket.d
printf "[Socket]\nSocketMode=0660\nSocketUser=clamav\nSocketGroup=clamav\n" > /etc/systemd/system/clamav-daemon.socket.d/open-ngfw.conf; systemctl daemon-reload; systemctl restart clamav-daemon.socket; ok "socket restrito ao grupo clamav, limite de 25 MB"
SOCK=$(awk '/^LocalSocket /{print $2}' /etc/clamav/clamd.conf); ok "socket: ${SOCK:-?}"
if [ $DADOS -eq 1 ]; then
  systemctl stop clamav-freshclam >/dev/null 2>&1
  if timeout 600 freshclam --quiet >/dev/null 2>&1; then ok "assinaturas atualizadas (freshclam)"; else ls /var/lib/clamav/*.c[lv]d >/dev/null 2>&1 && warn "freshclam falhou; usando as assinaturas existentes" || fail "sem assinaturas do ClamAV"; fi
fi
systemctl enable --now clamav-freshclam >/dev/null 2>&1; systemctl restart clamav-daemon >/dev/null 2>&1
for i in $(seq 1 90); do [ -S "$SOCK" ] && clamdscan --ping 1:1 >/dev/null 2>&1 && break; sleep 2; done
EICAR=$(printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD' '-ANTIVIRUS-TEST-FILE!$H+H*')
r=$(printf '%s' "$EICAR" | clamdscan --stream --no-summary - 2>&1 || true)
echo "$r" | grep -q 'FOUND' && ok "teste EICAR detectado: $(echo "$r" | sed 's/.*: //')" || fail "clamd não detectou o EICAR: $r"
r=$(printf 'arquivo inofensivo' | clamdscan --stream --no-summary - 2>&1 || true); echo "$r" | grep -q 'OK' && ok "arquivo limpo aprovado" || fail "teste de arquivo limpo falhou: $r"

fase "4/6 Suricata"
SURI_UPD_LOG=$(mktemp /tmp/suricata-update.XXXXXX.log); SURI_TEST_LOG=$(mktemp /tmp/suricata-test.XXXXXX.log)
if [ $DADOS -eq 1 ]; then
  if timeout 900 suricata-update >"$SURI_UPD_LOG" 2>&1; then ok "regras ET Open atualizadas ($(grep -Eo 'Loaded [0-9]+ rules' "$SURI_UPD_LOG" | tail -1))"; else fail "suricata-update falhou (veja $SURI_UPD_LOG)"; fi
fi
if suricata -T -c /etc/suricata/suricata.yaml >"$SURI_TEST_LOG" 2>&1; then ok "suricata -T aprovou a configuração"; else fail "suricata -T falhou (veja $SURI_TEST_LOG)"; fi

fase "5/6 Unbound e lista de categorias"
if [ $DADOS -eq 1 ]; then
  W=$(mktemp -d /var/tmp/ut1.XXXXXX); chmod 700 "$W"; A="$W/blacklists.tar.gz"
  if [ -n "$UT1_LOCAL" ]; then cp "$UT1_LOCAL" "$A"; else for u in "${UT1_URLS[@]}"; do curl -fsSL -m 600 -o "$A" "$u" 2>/dev/null && break; done; fi
  if [ -s "$A" ] && gzip -t "$A" 2>/dev/null; then
    # o arquivo é dado não confiável: rejeita caminhos absolutos, '..', fora de blacklists/, symlinks, hardlinks e especiais ANTES de extrair
    if ! python3 -I - "$A" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tf:
    for m in tf.getmembers():
        if not m.name.startswith("blacklists/") or m.name.startswith("/") or ".." in m.name.split("/"):
            raise SystemExit(1)
        if not (m.isfile() or m.isdir()):
            raise SystemExit(1)
PY
    then fail "lista UT1 com caminhos ou entradas suspeitas: descartada"
    else
      tar -xzf "$A" -C "$W" --no-same-owner --no-same-permissions
      find "$W/blacklists" -type f -exec chmod a-x,a+r {} +; find "$W/blacklists" -type d -exec chmod a+rx {} +
      if [ -s "$W/blacklists/malware/domains" ]; then
        rm -rf "$LISTAS.novo"; install -d -m 0755 "$(dirname "$LISTAS")"; mv "$W/blacklists" "$LISTAS.novo"; rm -rf "$LISTAS.antigo"
        [ -d "$LISTAS" ] && mv "$LISTAS" "$LISTAS.antigo"; mv "$LISTAS.novo" "$LISTAS"; chown -R root:root "$LISTAS"
        ok "lista UT1: $(ls -d "$LISTAS"/*/ | wc -l) categorias em $LISTAS ($(wc -l < "$LISTAS/malware/domains") domínios em malware)"
      else fail "lista UT1 sem malware/domains: descartada"; fi
    fi
  else fail "não foi possível obter uma lista UT1 válida"; fi
  rm -rf "$W"
fi
T=/etc/unbound/unbound.conf.d/zz-open-ngfw-teste.conf
UNBOUND_TEST_LOG=$(mktemp /tmp/unbound-check.XXXXXX.log)
trap 'rm -f "$T" "$UNBOUND_TEST_LOG"' EXIT
cat > "$T" <<'EOF'
server:
    local-zone: "bloq.ngfw-teste.example." always_nxdomain
    local-zone: "ngfw-teste.example." transparent
    local-data: "ok.ngfw-teste.example. 60 IN A 192.0.2.1"
EOF
if unbound-checkconf >"$UNBOUND_TEST_LOG" 2>&1; then ok "unbound-checkconf aprovou"; else fail "unbound-checkconf falhou: $(tail -1 "$UNBOUND_TEST_LOG")"; fi
systemctl enable unbound >/dev/null 2>&1; systemctl restart unbound >/dev/null 2>&1; sleep 2
b=$(dig +time=3 +tries=1 @127.0.0.1 a.bloq.ngfw-teste.example A 2>/dev/null | grep -o 'status: [A-Z]*' | head -1)
a=$(dig +time=3 +tries=1 +short @127.0.0.1 ok.ngfw-teste.example A 2>/dev/null | head -1)
[ "$b" = "status: NXDOMAIN" ] && ok "domínio bloqueado responde NXDOMAIN" || fail "bloqueio por DNS não funcionou ($b)"
[ "$a" = "192.0.2.1" ] && ok "domínio liberado resolve" || fail "domínio de controle não resolveu ($a)"
rm -f "$T" "$UNBOUND_TEST_LOG"; trap - EXIT; unbound-checkconf >/dev/null 2>&1 && systemctl reload unbound >/dev/null 2>&1; ok "configuração de teste removida"

fase "6/6 Resumo"
for u in clamav-daemon clamav-freshclam unbound suricata; do printf '  %-18s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null)"; done
echo "  Suricata parado de propósito; IPS inline e filtro web só entram quando o painel gerar os arquivos e o gk-ngfw-engines apply for executado."
echo "  Falhas: $FALHAS | Avisos: $AVISOS"
[ $FALHAS -eq 0 ] && echo "  RESULTADO: OK" || { echo "  RESULTADO: COM FALHAS"; exit 1; }
