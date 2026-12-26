# Como contribuir

1. Para mudanças grandes, abra uma issue antes e descreva a ideia.
2. Crie um branch a partir de `main` e mantenha o pull request pequeno, com um assunto só.
3. Explique o que mudou, por quê e como você testou.

## Regras do projeto

- **Instaladores simulam por padrão.** Só alteram o sistema com `--aplicar`.
- **O painel nunca vira root.** Ação privilegiada nova entra na lista fixa do `gk-ngfw-fix`, que confere de novo todos os dados recebidos.
- **Mudança que pode cortar o acesso** precisa de confirmação e retorno automático.
- **Só mexa nas tabelas do projeto** no nftables.
- **Textos do painel** são escritos em inglês no código e traduzidos em `lib/locales/pt-BR.ts`.
- **Nunca inclua** senhas, chaves, tokens, IPs ou nomes de redes reais.

## Antes de enviar

```bash
cd frontend-src/frontend && npm ci && npm run build
bash -n caminho/do/script.sh
python3 -m py_compile fix/*.py
```

Teste mudanças de firewall e rede em uma VM ou em um namespace isolado, nunca em um gateway em uso.
