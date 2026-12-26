#!/usr/bin/env python3
"""Antivírus no tráfego do proxy (av-apply): c-icap + ClamAV. O Squid passa a consultar quando o marcador existe."""
import os, re, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gklib
from gklib import die, run, write

C, MARK = "/etc/c-icap", "/etc/c-icap/gk-ativo"


def main():
    cfg = gklib.settings("av")
    if not isinstance(cfg, dict):
        die("Configuração do antivírus inválida.")
    if not cfg.get("web"):
        if os.path.exists(MARK):
            os.remove(MARK)
        run("systemctl", "disable", "--now", "c-icap")
        print("Antivírus no tráfego desligado.")
        return
    mb = min(100, max(1, int(cfg.get("max_mb", 25))))
    base = open(f"{C}/c-icap.conf.default").read()
    base = re.sub(r"(?m)^(Port|User|Group|TmpDir|ServerName|ServerAdmin|Service echo|Include|DebugLevel|StartServers|MaxServers)\b.*$", r"#gk \g<0>", base)
    write(f"{C}/c-icap.conf", base + f"\n# GateKeeper NGFW (gk-ngfw-fix av-apply)\nPort 127.0.0.1:1344\nUser c-icap\nGroup clamav\nTmpDir /var/tmp\nServerName gateway\nServerAdmin admin@localhost\nDebugLevel 1\nStartServers 2\nMaxServers 20\nInclude clamd_mod.conf\nInclude virus_scan.conf\n", 0o644)
    write(f"{C}/clamd_mod.conf", "Module common clamd_mod.so\nclamd_mod.ClamdSocket /var/run/clamav/clamd.ctl\n", 0o644)
    write(f"{C}/virus_scan.conf", f"Service antivirus_module virus_scan.so\nServiceAlias srv_clamav virus_scan\nServiceAlias avscan virus_scan?allow204=on&sizelimit=off&mode=simple\nvirus_scan.ScanFileTypes TEXT DATA EXECUTABLE ARCHIVE GIF JPEG JPEG2000 BMP PNG TIFF SWF MSOFFICE PDF BINARY\nvirus_scan.SendPercentData 5\nvirus_scan.StartSendPercentDataAfter 2M\nvirus_scan.MaxObjectSize {mb}M\nvirus_scan.DefaultEngine clamd\nvirus_scan.PassOnError on\n", 0o644)
    # o módulo pergunta a versão ao ClamAV ao subir; sem resposta ele não se registra e deixa tudo passar
    p = "/etc/clamav/clamd.conf"
    d = open(p).read()
    if not re.search(r"(?m)^EnableVersionCommand (true|yes)", d):
        d = re.sub(r"(?m)^EnableVersionCommand .*\n", "", d) + "EnableVersionCommand true\n"
        write(p, d, 0o644)
        run("systemctl", "restart", "clamav-daemon", timeout=180)
    if run("systemctl", "is-active", "clamav-daemon")[1].strip() != "active":
        run("systemctl", "start", "clamav-daemon", timeout=60)
    for _ in range(90):                                     # carregar as assinaturas leva dezenas de segundos
        if run("clamdscan", "--ping", "1", timeout=10)[0] == 0:
            break
        time.sleep(2)
    d = open("/etc/default/c-icap").read()
    write("/etc/default/c-icap", re.sub(r"(?m)^START=.*$", "START=yes", d), 0o644)
    run("systemctl", "enable", "c-icap")
    if run("systemctl", "restart", "c-icap")[0]:
        die("O serviço de inspeção (c-icap) não subiu.")
    # só diz que está ligado se pegar o arquivo de teste padrão (usa diretório privado do root em /run)
    out = ""
    with tempfile.TemporaryDirectory(dir="/run", prefix="gk-av-") as td:
        test = os.path.join(td, "eicar.com")
        write(test, "X5O!P%@AP[4" + chr(92) + "PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-" + "FILE!$H+H*", 0o600)
        for _ in range(15):
            _, o, e = run("c-icap-client", "-i", "127.0.0.1", "-p", "1344", "-s", "srv_clamav", "-f", test, "-resp", "http://teste/", "-v", timeout=15)
            out = o + e
            if "X-Infection-Found" in out:
                break
            time.sleep(1)
    if "X-Infection-Found" not in out:
        if os.path.exists(MARK):
            os.remove(MARK)
        run("systemctl", "disable", "--now", "c-icap")
        die("O antivírus não identificou o arquivo de teste; a inspeção não foi ligada.")
    write(MARK, "", 0o644)
    print("Antivírus ligado ao proxy (arquivo de teste identificado).")


main()
