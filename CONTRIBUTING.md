# Como contribuir

Este repositório segue o [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Mudança de decisão
de arquitetura entra primeiro no documento (ou num ADR em §10) e só depois no código.

## Fluxo

1. Crie uma branch a partir da `main`.
2. Abra um PR pequeno, focado em **um** passo do marco em andamento (ver §8 do ARCHITECTURE).
3. Preencha o template do PR, incluindo o checklist da Definition of Done.
4. O merge só acontece com o job **DoD** do CI verde e revisão aprovada.

## Definition of Done (DoD)

Um PR está pronto quando **todos** os itens que se aplicam a ele passam. O CI verifica os
itens automáticos; o job `DoD` agrega os demais jobs e falha se qualquer um falhar.

### Todo PR

| Item | Como é verificado | Job do CI |
| :--- | :--- | :--- |
| `go test ./...` passa (com `-race`), `go vet` e `golangci-lint` sem apontamentos, código em `gofmt` | Automático, em `proto/`, `server/` e `agent/` | `Go (proto)`, `Go (server)`, `Go (agent)` |
| `tsc` sem erros e `vitest` passando em `web/` | Automático | `Web (tsc + vitest)` |
| Imagens buildam para `linux/amd64` e `linux/arm64` | `docker buildx` multi-arch + execução do binário arm64 via QEMU | `Imagem server`, `Imagem agent` |
| `docker compose up` sobe e `GET /healthz` responde 200 em até 60 s | [`scripts/compose-smoke.sh`](scripts/compose-smoke.sh) | `docker compose up + /healthz + agente conectado` |
| O agente conecta ao servidor | O smoke test cria o administrador (`scripts/primeiro-acesso.sh`), confere que a API recusa quem não tem sessão, faz login e exige, em até 60 s, um agente em `GET /api/agents` com `connected: true` e `last_ping_ok` preenchido (pareamento + WSS/mTLS + PING assinado respondido) e nenhum comando recusado | `docker compose up + /healthz + agente conectado` |
| Teste de contrato do protocolo WSS, e comando sem assinatura ou com assinatura inválida é rejeitado | Testes Go `TestContract*` em `proto/`, `server/` e `agent/`. O job confere que os testes obrigatórios existem e passam, e avisa quando os vetores em `proto/testdata/` mudam | `Contrato do protocolo WSS` |
| A documentação acompanha a mudança (README, ARCHITECTURE ou ADR) | Revisão humana, pelo checklist do PR | — |

### Por tipo de PR

| Tipo | Item | Situação no CI |
| :--- | :--- | :--- |
| Descoberta e portas | Testes com pcaps gravados e servidor TCP/UDP falso, cobrindo o limite de 6 conexões por aparelho e a regra de 2 falhas no UDP | Testes Go comuns, rodados no `go test` |
| Persistência | Migrations sobem e descem, e o backup `.bak` é gerado | Testes Go comuns, rodados no `go test` |
| Interface | E2E mínimo com Playwright: faz login e vê a lista de aparelhos | Job `E2E Playwright` (`web/e2e/`, `npm run e2e`): compila a SPA, embute no `asm-server`, grava a rede de demonstração com `asm-devseed` e testa no Chromium |

### Fora do CI

A validação numa **LAN real** (ARP, mDNS, SSDP, NetBIOS e sondagem de portas contra
aparelhos de verdade) não roda no CI: os runners do GitHub não têm uma rede local com
dispositivos. Ela é um checklist manual por marco, executado num host Linux com acesso
L2 (bare metal, VM em bridge ou Raspberry Pi). Docker Desktop no macOS/Windows **não**
serve para essa validação. O checklist da descoberta e da sondagem de portas está em
[docs/discovery-lan-checklist.md](docs/discovery-lan-checklist.md).

## Ambiente local

Pré-requisitos: Go 1.26+ (o CI usa 1.27), Node 22+ (o CI usa 24), Docker com Buildx e
Compose, e `golangci-lint` v2.

```bash
make test     # go test + vitest
make test-contract  # só os TestContract* do protocolo
make lint     # gofmt, go vet, golangci-lint e tsc
make smoke    # docker compose up + /healthz 200 em até 60 s
make images   # buildx multi-arch (amd64 + arm64), sem push
make dev-web  # Vite em :5173, com proxy para o asm-server em :8080
```

Rodar o servidor com a SPA embutida, sem Docker:

```bash
make web-embed                 # compila web/ e copia para server/internal/webui/dist
cd server && go run ./cmd/server
```

## Convenções

- Código, comentários, mensagens de commit e documentação em **PT-BR**. Identificadores
  em inglês.
- Commits no formato `tipo: descrição` (`feat`, `fix`, `docs`, `test`, `ci`, `chore`,
  `refactor`).
- Mudança que o técnico percebe na tela entra também em `web/src/whatsNew.ts` (janela
  *Novidades*), em PT e EN. Ao criar a tag de uma versão (`v0.2.0`), ponha o mesmo número
  no bloco do topo.
- Sem dependência nova sem motivo no PR. O servidor e o agente compilam com
  `CGO_ENABLED=0` (SQLite via `modernc.org/sqlite`, conforme ADR-001).
