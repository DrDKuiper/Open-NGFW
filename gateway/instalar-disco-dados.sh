#!/usr/bin/env bash
# Disco só dos logs: um volume (cota rígida) por tipo de registro, num grupo LVM separado do sistema.
# SIMULA por padrão; --aplicar executa. Uso: instalar-disco-dados.sh [--aplicar] /dev/xvdb
# Só formata disco inteiro e sem assinatura. Ampliar um volume depois, com tudo ligado: lvextend -r -L +50G gk-dados/<nome>
set -euo pipefail
APLICAR=0; [ "${1:-}" = "--aplicar" ] && { APLICAR=1; shift; }
DISCO=${1:?informe o disco, ex.: /dev/xvdb}
VG=gk-dados
VOLUMES="eventos:150G:/var/lib/clickhouse suricata:100G:/var/log/suricata firewall:40G:/var/log/gk-firewall proxy:30G:/var/log/squid"
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
[ -b "$DISCO" ] || { echo "$DISCO não é um disco"; exit 1; }
vgs "$VG" >/dev/null 2>&1 && { echo "o grupo $VG já existe: nada a fazer"; exit 0; }
[ "$(lsblk -nro NAME "$DISCO" | wc -l)" = 1 ] && [ -z "$(wipefs -n "$DISCO")" ] || { echo "$DISCO já tem partições ou dados: recusado"; exit 1; }
command -v rsync >/dev/null || { echo "instale o rsync"; exit 1; }
SIZE_BYTES=$(blockdev --getsize64 "$DISCO")
MIN_BYTES=$((320 * 1024 * 1024 * 1024))
[ "$SIZE_BYTES" -ge "$MIN_BYTES" ] || { echo "$DISCO tem $((SIZE_BYTES / 1073741824)) GiB; mínimo necessário: 320 GiB"; exit 1; }
run() { if [ $APLICAR -eq 1 ]; then echo "+ $*"; "$@"; else echo "[simulação] $*"; fi; }
sinal() { if systemctl is-active -q "$2"; then run systemctl kill -s "$1" --kill-whom=main "$2"; fi; }

# se algo falhar no meio, ninguém fica congelado
[ $APLICAR -eq 1 ] && trap 'systemctl kill -s CONT --kill-whom=main suricata ulogd2 gk-suricata-espelho 2>/dev/null || true' EXIT

run pvcreate -q "$DISCO"
run vgcreate -q "$VG" "$DISCO"
for v in $VOLUMES; do
  IFS=: read -r nome tam dir <<<"$v"
  run lvcreate -q -y -W y -L "$tam" -n "$nome" "$VG"
  run mkfs.ext4 -q -m 0 -L "gk-$nome" "/dev/$VG/$nome"
done

# quem grava ou lê para durante a troca; Suricata e ulogd congelam e reabrem com HUP
run systemctl stop gk-ngfw-report.timer gk-ngfw-report.service gk-ngfw-logrotate.timer gk-ngfw-log-ingest clickhouse-server
if systemctl is-active -q rsyslog; then run systemctl stop rsyslog; RSYSLOG_WAS=1; else RSYSLOG_WAS=0; fi
if systemctl is-active -q squid; then run systemctl stop squid; SQUID_WAS=1; else SQUID_WAS=0; fi
for v in $VOLUMES; do
  IFS=: read -r nome _ dir <<<"$v"
  novo=/mnt/gk-novo-$nome
  run install -d "$dir" "$novo"
  run mount -o noatime "/dev/$VG/$nome" "$novo"
  run rmdir "$novo/lost+found"
  svcs=()
  case $nome in
    suricata) svcs=(suricata gk-suricata-espelho) ;;
    firewall) svcs=(ulogd2) ;;
  esac
  run rsync -aHAX "$dir/" "$novo/"
  for s in "${svcs[@]}"; do sinal STOP "$s"; done
  run rsync -aHAX --delete "$dir/" "$novo/"
  run umount "$novo"
  run rmdir "$novo"
  if [ $APLICAR -eq 1 ]; then
    uuid=$(blkid -s UUID -o value "/dev/$VG/$nome")
    [ -n "$uuid" ] || { echo "UUID vazio para /dev/$VG/$nome"; exit 1; }
    if ! grep -Fq " $dir " /etc/fstab; then
      echo "UUID=$uuid $dir ext4 defaults,noatime,nofail 0 2" >> /etc/fstab
    fi
  else
    echo "[simulação] registrar UUID de /dev/$VG/$nome ($dir) em /etc/fstab"
  fi
  run systemctl daemon-reload
  run mount "$dir"
  for s in "${svcs[@]}"; do sinal HUP "$s"; sinal CONT "$s"; done
done

# o banco não pode nascer vazio no disco do sistema se este disco faltar; os demais só esperam a montagem
dropin() {
  local svc="$1"; shift
  if [ $APLICAR -eq 1 ]; then
    install -d "/etc/systemd/system/${svc}.service.d"
    { echo "[Unit]"; printf '%s\n' "$@"; } > "/etc/systemd/system/${svc}.service.d/gk-disco.conf"
  else
    echo "[simulação] escrever /etc/systemd/system/${svc}.service.d/gk-disco.conf: $*"
  fi
}
dropin clickhouse-server "RequiresMountsFor=/var/lib/clickhouse"
for s in suricata:/var/log/suricata ulogd2:/var/log/gk-firewall squid:/var/log/squid; do
  u=$(systemd-escape -p --suffix=mount "${s#*:}")
  dropin "${s%%:*}" "Wants=$u" "After=$u"
done
run systemctl daemon-reload
# os arquivos copiados têm outro inode: sem isto o gravador do banco releria tudo
ajustar_posicao() {
  python3 - <<'P'
import glob, json, os
for f in glob.glob("/var/lib/gk-ngfw-logs/*.json"):
    s = json.load(open(f))
    for p, v in s.get("files", {}).items():
        if os.path.exists(p):
            v["ino"] = os.stat(p).st_ino
    tmp = f + ".tmp"
    with open(tmp, "w") as out:
        json.dump(s, out)
    os.replace(tmp, f)
P
}
run ajustar_posicao
[ "$SQUID_WAS" = 1 ] && run systemctl start squid
[ "$RSYSLOG_WAS" = 1 ] && run systemctl start rsyslog
run systemctl start clickhouse-server gk-ngfw-log-ingest gk-ngfw-report.timer gk-ngfw-logrotate.timer
systemctl is-active -q crowdsec && run systemctl restart crowdsec
echo "Cópias antigas continuam no disco do sistema, escondidas sob as montagens. Apague só depois de conferir."
