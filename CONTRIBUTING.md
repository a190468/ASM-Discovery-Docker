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
| `go test ./...` passa (com `-race`), `go vet` e `golangci-lint` sem apontamentos, código em `gofmt` | Automático, em `server/` e `agent/` | `Go (server)`, `Go (agent)` |
| `tsc` sem erros e `vitest` passando em `web/` | Automático | `Web (tsc + vitest)` |
| Imagens buildam para `linux/amd64` e `linux/arm64` | `docker buildx` multi-arch + execução do binário arm64 via QEMU | `Imagem server`, `Imagem agent` |
| `docker compose up` sobe e `GET /healthz` responde 200 em até 60 s | [`scripts/compose-smoke.sh`](scripts/compose-smoke.sh) | `docker compose up + /healthz` |
| Num PR com agente, o agente conecta ao servidor | Hoje o smoke test só exige o agente rodando sem reinícios. Passa a exigir a conexão no PR do protocolo WSS | `docker compose up + /healthz` |
| Se mexe no protocolo WSS, há teste de contrato, e comando sem assinatura é rejeitado | Testes Go com prefixo `TestContract`, rodados no `go test` | `Go (*)` + revisão |
| A documentação acompanha a mudança (README, ARCHITECTURE ou ADR) | Revisão humana, pelo checklist do PR | — |

### Por tipo de PR

| Tipo | Item | Situação no CI |
| :--- | :--- | :--- |
| Descoberta e portas | Testes com pcaps gravados e servidor TCP/UDP falso, cobrindo o limite de 6 conexões por aparelho e a regra de 2 falhas no UDP | Testes Go comuns, rodados no `go test` |
| Persistência | Migrations sobem e descem, e o backup `.bak` é gerado | Testes Go comuns, rodados no `go test` |
| Interface | E2E mínimo com Playwright: faz login e vê a lista de aparelhos | Job `E2E Playwright`; liga sozinho quando existir `web/e2e/` com o script `npm run e2e` |

### Fora do CI

A validação numa **LAN real** (ARP, mDNS, SSDP, NetBIOS e sondagem de portas contra
aparelhos de verdade) não roda no CI: os runners do GitHub não têm uma rede local com
dispositivos. Ela é um checklist manual por marco, executado num host Linux com acesso
L2 (bare metal, VM em bridge ou Raspberry Pi). Docker Desktop no macOS/Windows **não**
serve para essa validação.

## Ambiente local

Pré-requisitos: Go 1.24+ (o CI usa 1.27), Node 22+ (o CI usa 24), Docker com Buildx e
Compose, e `golangci-lint` v2.

```bash
make test     # go test + vitest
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
- Sem dependência nova sem motivo no PR. O servidor e o agente compilam com
  `CGO_ENABLED=0` (SQLite via `modernc.org/sqlite`, conforme ADR-001).
