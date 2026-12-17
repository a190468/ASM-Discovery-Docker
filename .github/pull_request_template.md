## O que muda

<!-- Uma ou duas frases. Qual passo do marco este PR cobre? -->

## Por quê

<!-- Link para a seção do docs/ARCHITECTURE.md, ADR ou issue. -->

## Como testar

<!-- Comandos e o resultado esperado. -->

## Definition of Done

Itens automáticos (o job **DoD** do CI precisa estar verde):

- [ ] `go test`, `go vet` e `golangci-lint` passam em `proto/`, `server/` e `agent/`
- [ ] Testes de contrato do protocolo (`TestContract*`) passam
- [ ] `tsc` e `vitest` passam em `web/`
- [ ] Imagens buildam para `linux/amd64` e `linux/arm64`
- [ ] `docker compose up` sobe e `/healthz` responde 200 em até 60 s

Itens que dependem do tipo de PR (marque N/A quando não se aplicar):

- [ ] Agente: conecta ao servidor no `docker compose up` (automático no smoke test)
- [ ] Protocolo WSS: mudou o fio? Vetores em `proto/testdata/` revisados e, se incompatível, nova versão do protocolo
- [ ] Descoberta/portas: testes com pcaps e servidor TCP/UDP falso (limite de 6 conexões por aparelho, 2 falhas no UDP)
- [ ] Persistência: migrations sobem e descem, backup `.bak` gerado
- [ ] Interface: e2e Playwright (login + lista de aparelhos)
- [ ] Documentação atualizada (README, ARCHITECTURE ou ADR)

Fora do CI:

- [ ] Validação manual em LAN real num host Linux (obrigatória no fechamento de cada marco)
