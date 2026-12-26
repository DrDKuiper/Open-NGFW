#!/usr/bin/env bash
# Verificação SOMENTE LEITURA: o host candidato a gateway está pronto? Não altera nada.
ok(){ printf '  [ ok ] %s\n' "$*"; }; no(){ printf '  [FALTA] %s\n' "$*"; F=1; }; av(){ printf '  [aviso] %s\n' "$*"; }
F=0; echo "== $(hostname) — $(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r)"
k=$(uname -r | cut -d. -f1); [ "$k" -ge 5 ] && ok "kernel >= 5" || no "kernel antigo (nftables completo exige >= 5)"
command -v nft >/dev/null && ok "nft $(nft --version | awk '{print $2}')" || no "nftables não instalado"
n=$(ls /sys/class/net | grep -v -E '^(lo|docker|veth|br-|virbr|dummy|gre|gretap|erspan|sit|tunl|ip6)' | wc -l)
[ "$n" -ge 2 ] && ok "$n interfaces físicas/virtuais ($(ls /sys/class/net | grep -v -E '^(lo|docker|veth|br-|virbr|dummy|gre|gretap|erspan|sit|tunl|ip6)' | tr '\n' ' '))" || no "só $n interface: um gateway precisa de pelo menos 2 (WAN e LAN)"
[ "$(sysctl -n net.ipv4.ip_forward)" = 1 ] && ok "ip_forward ligado" || av "ip_forward desligado (instalar 90-gk-ngfw-gateway.conf)"
command -v docker >/dev/null && ok "docker presente" || no "docker ausente (ou compilar o backend com Rust 1.75+)"
command -v suricata >/dev/null && ok "suricata presente (IPS/IDS do gateway)" || av "suricata ausente: o Open-NGFW não tem motor IPS próprio"
command -v conntrack >/dev/null && ok "conntrack (visão de estados)" || av "conntrack ausente"
for t in lldpcli snmpwalk dig ethtool; do command -v $t >/dev/null && ok "$t" || av "$t ausente (descoberta/diagnóstico)"; done
for p in 3000 8080; do ss -ltn | awk '{print $4}' | grep -q ":$p$" && no "porta $p já em uso" || ok "porta $p livre"; done
[ -d /etc/gk-ngfw ] && ok "/etc/gk-ngfw existe" || av "/etc/gk-ngfw ainda não existe"
echo "tabelas nft atuais: $(nft list tables 2>/dev/null | tr '\n' ';')"
exit $F
