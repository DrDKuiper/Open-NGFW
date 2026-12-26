<p align="center"><img src="docs/assets/banner.svg" alt="GateKeeper NGFW" width="100%"></p>

<p align="center">
  <a href="https://github.com/DrDKuiper/Open-NGFW/actions/workflows/ci.yml"><img src="https://github.com/DrDKuiper/Open-NGFW/actions/workflows/ci.yml/badge.svg" alt="Verificações"></a>
  <img src="https://img.shields.io/badge/Next.js-15-111827" alt="Next.js 15">
  <img src="https://img.shields.io/badge/backend-Rust-b45309" alt="Backend em Rust">
  <img src="https://img.shields.io/badge/Ubuntu-26.04-c2410c" alt="Ubuntu 26.04">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licen%C3%A7a-MIT-15803d" alt="Licença MIT"></a>
</p>

O GateKeeper NGFW transforma um servidor Ubuntu em gateway de rede com painel web em português. Ele reúne nftables, Suricata, Unbound, Squid, ClamAV, WireGuard e CrowdSec, e cuida de aplicar as mudanças com validação e retorno automático.

É derivado do [Open-NGFW](https://github.com/hungtrungthinh/Open-NGFW) 0.1.0. O projeto original cadastra e gera as configurações; este acrescenta o que falta para colocá-las em funcionamento.

> **English:** GateKeeper NGFW turns an Ubuntu server into a network gateway with a web panel, built on Open-NGFW. Documentation is in Brazilian Portuguese; the panel is available in Portuguese and English.

> [!WARNING]
> Projeto em desenvolvimento, sem auditoria de segurança independente. Use primeiro em laboratório e tenha acesso ao console do servidor antes de aplicar regras de rede.

## Recursos

| Área | O que faz |
|---|---|
| **Firewall e NAT** | Regras por zona, listas de endereços e portas, horários e limites, simulação de regras e bloqueio por país |
| **Prevenção de invasão** | Suricata em modo de detecção ou bloqueio, com escolha das zonas inspecionadas |
| **Web e DNS** | Proxy Squid, categorias, listas de domínios, busca segura e bloqueio de DoH, DoT e QUIC |
| **Antivírus** | ClamAV integrado ao proxy |
| **Resposta a ameaças** | CrowdSec, análise de comportamento e quarentena de equipamentos |
| **VPN** | WireGuard, OpenVPN e Tailscale |
| **Rede** | Interfaces, zonas, rotas estáticas, failover entre links e controle de banda |
| **Visibilidade** | Logs ao vivo, histórico em ClickHouse, fluxos IPFIX, relatórios e diagnóstico |
| **Integrações** | Syslog para SIEM e avisos por Telegram, Slack, Teams, Discord ou webhook |

## Arquitetura

```mermaid
flowchart LR
  U([Administração]) -->|HTTPS| P[Painel<br/>Next.js]
  P -->|API local| B[Backend<br/>Rust + SQLCipher]
  P -->|pedido por nome| F[gk-ngfw-fix<br/>root, lista fixa de ações]
  F -->|valida e aplica| K[nftables, rotas e VPN]
  F --> M[Suricata, Unbound, Squid,<br/>ClamAV e CrowdSec]
  K --> L[(ClickHouse)]
  M --> L
  L --> P
```

O painel e o backend rodam com um usuário sem privilégios. Quando algo exige root, o painel só pede uma ação pelo nome; o `gk-ngfw-fix` confere os dados de novo antes de executar.

Mudanças arriscadas, como regras de firewall e o endereço de gerência, são desfeitas sozinhas se ninguém confirmar em cinco minutos.

## Requisitos

- Ubuntu 26.04 com systemd e nftables, em servidor ou VM dedicada
- Duas placas de rede, uma para WAN e outra para LAN
- Acesso ao console, para o caso de perder a rede
- Para compilar: Node.js 22 e Rust 1.93 ou mais recente, de preferência **fora** do gateway

## Começo rápido

Para ver o painel na sua máquina, com um backend já em execução:

```bash
cd frontend-src/frontend
npm ci

export OPEN_NGFW_BACKEND_URL=http://127.0.0.1:3000
export OPEN_NGFW_API_TOKEN=token-do-backend
export OPEN_NGFW_UI_USER=admin
export OPEN_NGFW_UI_PASSWORD=escolha-uma-senha

npm run dev
```

Abra `http://localhost:8080/gateway`. Sem o backend, a tela de login funciona, mas as páginas ficam sem dados.

Para instalar em um servidor, siga o **[guia de instalação](docs/INSTALACAO.md)**. Os instaladores simulam por padrão e só alteram o sistema com `--aplicar`.

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `frontend-src/frontend` | Painel web |
| `backend-src` | Backend derivado do Open-NGFW |
| `fix` | Ações privilegiadas: firewall, rede, VPN, DNS, CrowdSec e outras |
| `engines`, `proxy` | Suricata, Unbound, ClamAV e Squid |
| `logs`, `fluxos` | Coleta, histórico e relatórios |
| `borda` | Envio de bloqueios a um roteador MikroTik |
| `gateway`, `open-ngfw`, `systemd`, `compose` | Preparação do servidor e serviços |

## Limitações conhecidas

- DHCP e VLAN são apenas cadastro: ainda não têm efeito na rede.
- O tráfego HTTPS não é descriptografado.
- Não há alta disponibilidade nem gestão central.
- A restauração de backup é parcial; o painel mostra o que não voltou.
- O painel tem uma única conta de acesso.
- A API do backend deve ficar restrita a `127.0.0.1`.

## Contribuição e segurança

Leia o [guia de contribuição](CONTRIBUTING.md) antes de abrir um pull request. Para relatar uma vulnerabilidade, siga a [política de segurança](SECURITY.md) e não abra uma issue pública.

## Créditos e licença

O backend e a base do painel vêm do [Open-NGFW](https://github.com/hungtrungthinh/Open-NGFW), de hungtrungthinh, que se declara sob licença MIT. As partes acrescentadas aqui são de DrDKuiper e também usam a [licença MIT](LICENSE).

Geolocalização de IPs por [DB-IP](https://db-ip.com), sob licença CC BY 4.0.
