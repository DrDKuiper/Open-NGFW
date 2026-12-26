# GateKeeper NGFW

Painel e ferramentas de gateway para Ubuntu, feitos sobre o [Open-NGFW](https://github.com/hungtrungthinh/Open-NGFW) 0.1.0.

- `frontend-src/frontend`: painel (Next.js).
- `backend-src`: backend em Rust, derivado do Open-NGFW, com correções.
- `fix`: ações privilegiadas do painel (firewall, rede, VPN, DNS, CrowdSec).
- `engines`, `proxy`, `logs`, `fluxos`, `borda`, `gateway`: instaladores. Todos simulam por padrão e só agem com `--aplicar`.

Os endereços e nomes são exemplos: ajuste-os antes de instalar. Teste fora de produção.

Projeto original: Open-NGFW, de hungtrungthinh.
