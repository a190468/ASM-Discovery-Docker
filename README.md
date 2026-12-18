# ASM-Discovery Docker

Versão Docker + interface web do **ASM-Discovery**: inventário e monitoramento contínuo de
aparelhos em redes locais, com sondagem de portas, eventos e checagens de risco. A
referência funcional é a v0.8.5.

> **Estado:** Marco 1 em andamento. Já existem o CI com a Definition of Done, as imagens
> multi-arch, o `docker compose` standalone e o protocolo WSS v1 entre agente e servidor
> (mTLS, comandos assinados, política local com kill-switch, buffer com reenvio). Os
> comandos ainda são stubs: descoberta, sondagem de portas e telas chegam nos próximos PRs.

## Componentes

| Diretório | O que é |
| :--- | :--- |
| [`server/`](server) | `asm-server` (Go): API, SPA embutida, CA interna e hub WSS dos agentes |
| [`agent/`](agent) | `asm-agent` (Go): coletor L2/L3 em `network_mode: host`, só com `NET_RAW` |
| [`web/`](web) | `asm-web`: SPA React + TypeScript + Tailwind (Vite) |
| [`proto/`](proto) | Contrato versionado agente ↔ servidor (módulo Go compartilhado + especificação) |
| [`deploy/agent/policy.yaml`](deploy/agent/policy.yaml) | Política local do agente (allowlist, limites, kill-switch) |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Arquitetura, ADRs e roadmap por marcos |

## Subir em modo standalone

Requer um **host Linux** com acesso L2 à rede monitorada (bare metal, VM em bridge ou
Raspberry Pi). No Docker Desktop (macOS/Windows) os containers sobem, mas o agente não
enxerga a LAN.

```bash
make up                               # docker compose up -d --build, com versão e commit
curl http://localhost:8080/healthz
# {"status":"ok","version":"0.0.0-dev.18","commit":"1d8a47d","time":"..."}
scripts/primeiro-acesso.sh            # cria o administrador (pede a senha sem eco)
```

O `make up` grava nas imagens a versão e o commit do checkout (`scripts/versao.sh`):
`git describe` quando há tag, senão `0.0.0-dev.<nº de commits>`, com `-dirty` se houver
alteração não commitada. Elas aparecem em **Sobre**, no `/healthz` e nos logs. Um
`docker compose up -d --build` direto continua funcionando, mas grava `dev`/`unknown`; para
usá-lo com a versão, rode antes `export $(scripts/versao.sh)`. `make version` mostra o que
será gravado. Cada versão vira uma tag de imagem nova; `docker image prune` limpa as antigas.

Depois abra `http://<host>:8080` e entre com o usuário criado. O primeiro acesso é pela
linha de comando, de propósito: a interface web nunca aceita criar o primeiro administrador,
para que ninguém na rede chegue antes de você. Para trocar uma senha esquecida:
`docker compose exec asm-server /asm-server admin reset-password --username <usuário>`.

Na primeira subida o servidor cria a CA interna e a chave de comando (volume
`asm-server-data`) e entrega ao agente local, pelo volume `asm-bootstrap`, a CA, a chave
pública de comando e um token de pareamento de uso único. O agente pareia, guarda o
próprio certificado (volume `asm-agent-data`) e conecta por WSS + mTLS na porta 8443, que
só escuta em loopback por padrão.

O inventário fica no banco SQLite `asm.db`, no mesmo volume `asm-server-data`. O servidor
aplica as migrations pendentes ao subir, sempre com um backup `asm.db.v<versão>.bak` antes.
Para operar à mão:

```bash
docker compose run --rm asm-server migrate status
docker compose run --rm asm-server migrate down   # volta uma versão (com backup .bak)
```

A interface fica em `http://<host>:8080`. Variáveis úteis: `ASM_HTTP_PORT` (padrão 8080),
`ASM_AGENT_PORT` (padrão 8443), `ASM_LOG_LEVEL` (`debug`, `info`, `warn`, `error`).

O que o agente pode tocar na rede é decidido no host, em
[`deploy/agent/policy.yaml`](deploy/agent/policy.yaml): sub-redes permitidas e negadas,
limites e o kill-switch do Scan Ativo (desligado por padrão). O servidor só consegue
restringir essa política, nunca ampliar.

Toda a API, inclusive `GET /api/agents`, exige login. A sessão vai num cookie `HttpOnly`
e `SameSite=Strict`, que sai `Secure` quando a requisição chega por HTTPS (proxy reverso
com `X-Forwarded-Proto: https`). Atrás de proxy, use `ASM_TRUST_PROXY=1` para a auditoria
registrar o IP real do cliente; `ASM_COOKIE_SECURE=true` força o `Secure`. Em HTTP puro
o login trafega sem criptografia: fora da rede de gestão, ponha um proxy TLS na frente.

`ASM_SUPPORT_EMAIL` define o e-mail que aparece em "Relatar um problema" (botão do inseto
na barra superior). Sem ele, a janela só mostra a versão. No compose, ponha no arquivo `.env`
ao lado do `docker-compose.yml` (modelo em `.env.example`) e rode `make up`:

```bash
cp .env.example .env
sed -i 's/^ASM_SUPPORT_EMAIL=.*/ASM_SUPPORT_EMAIL=suporte@exemplo.com.br/' .env
make up
```

Para ver a interface sem uma LAN de verdade, `make dev-demo` sobe o servidor com uma rede
de demonstração (usuário `admin`, senha `senha-demo-123`).

## Desenvolvimento

Veja [CONTRIBUTING.md](CONTRIBUTING.md) para o fluxo de PR, a Definition of Done e os
comandos `make`.

## Licença

[Apache 2.0](LICENSE).
