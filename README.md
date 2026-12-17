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
docker compose up -d --build
curl http://localhost:8080/healthz
# {"status":"ok","version":"dev","commit":"unknown","time":"..."}
curl http://localhost:8080/api/agents
# {"agents":[{"id":"agt_…","connected":true,"proto":1,"last_ping_ok":"…",…}]}
```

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

> `GET /api/agents` ainda não exige login. A autenticação chega no PR de interface do
> Marco 1; até lá, não exponha a porta 8080 fora da rede de gestão.

## Desenvolvimento

Veja [CONTRIBUTING.md](CONTRIBUTING.md) para o fluxo de PR, a Definition of Done e os
comandos `make`.

## Licença

[Apache 2.0](LICENSE).
