# Motores do gateway (IPS, filtro web, antivírus)

Nada aqui foi executado em produção: só o gerador (testes de unidade) e o `gk-ngfw-engines` (testado em raiz falsa).
Validar na VM do gateway, nesta ordem:
1. `./instalar-motores.sh` (simula) e depois `--aplicar`: instala suricata, unbound, clamav-daemon.
2. Copiar `unbound-base.conf.example` para `/etc/unbound/unbound.conf.d/00-base.conf` e ajustar interface/LAN.
3. Copiar a lista UT1 para o diretório de `OPEN_NGFW_LISTS_DIR` (CC-BY-SA 4.0, tratar como dados).
4. No painel: configurar, **Gerar arquivos**; copiar `run/engines` para `/var/lib/open-ngfw/engines`.
5. `gk-ngfw-engines plan` e depois `apply` (valida com `suricata -T` e `unbound-checkconf`; reverte se falhar).
6. Modo IPS só depois de testar em IDS; mantenha "falhar aberto" ligado até confirmar a fila do Suricata.
Limites: sem interceptação TLS; antivírus só em arquivos enviados ao painel; filtro por DNS não vale para clientes com outro DNS/DoH.
