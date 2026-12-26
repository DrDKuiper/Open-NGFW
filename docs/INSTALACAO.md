# Instalação

> [!CAUTION]
> Use um servidor novo e dedicado, com acesso ao console. Um erro nas regras ou no endereço de rede pode cortar o acesso remoto.

Os endereços, zonas e domínios deste repositório são exemplos (`10.0.0.0/16`, `example.com`). Revise-os antes de instalar, principalmente em `fix/gk-ngfw-fix`, `fix/instalar-fix.sh`, `fix/gk-ngfw-tls`, `fluxos/` e `borda/`.

## 1. Compilar

Em outra máquina:

```bash
(cd backend-src && cargo build --release)
(cd frontend-src/frontend && npm ci && npm run build)
```

Monte um `.tar.gz` com esta estrutura:

```text
bin/open-ngfw        de backend-src/target/release/open-ngfw
frontend/            .next, node_modules, package.json, next.config.js e gk-server.js
```

## 2. Conferir o servidor

```bash
sudo gateway/check-host.sh      # só leitura
```

## 3. Instalar

Rode cada script primeiro sem `--aplicar` e leia o que ele faria. Depois, nesta ordem:

```bash
sudo engines/instalar-motores.sh --aplicar
sudo open-ngfw/instalar-open-ngfw.sh pacote.tar.gz 10.0.0.1 --aplicar
sudo fix/instalar-fix.sh --aplicar
sudo proxy/instalar-proxy.sh --aplicar
sudo logs/instalar-logs.sh --aplicar
sudo logs/instalar-clickhouse.sh --aplicar
```

Troque `10.0.0.1` pelo IP do servidor na rede interna. A senha inicial é gerada no servidor e fica em `/opt/open-ngfw/run/ui.cred`, que só o root lê.

Opcionais:

| Script | Para quê |
|---|---|
| `gateway/instalar-crowdsec.sh` | Instalar o CrowdSec. Ele registra o servidor na central do projeto e envia a ela os IPs que atacaram |
| `gateway/instalar-disco-dados.sh` | Separar os logs em um disco próprio. **Formata o disco informado** |
| `fluxos/instalar-fluxos.sh` | Receber fluxos IPFIX de um roteador |
| `borda/instalar-borda.sh` | Enviar bloqueios a um roteador MikroTik |
| `fix/definir-telegram.sh` | Receber avisos no Telegram |

## 4. Configurar e aplicar

1. Entre em `https://IP-DO-SERVIDOR/gateway` e confira interfaces e zonas.
2. Cadastre as regras de firewall e NAT.
3. Aplique e **confirme em até cinco minutos**. Sem confirmação, a mudança é desfeita.
4. Ligue os motores um por vez. Comece o Suricata no modo de detecção.

## Cuidados

- **Não execute** `backend-src/install.sh` nem o `preflight` do projeto original em um gateway: eles podem apagar as regras de firewall do servidor.
- Mantenha o backend em `127.0.0.1`.
- O arquivo de backup contém chaves e tokens em texto aberto. Guarde-o em local seguro.
