# ASM-Discovery Docker

Versão Docker + interface web do **ASM-Discovery**: inventário e monitoramento contínuo de
aparelhos em redes locais, com sondagem de portas, eventos e checagens de risco. A
referência funcional é a v0.8.5.

> **Estado:** esqueleto do Marco 1. Já existem a estrutura do repositório, o CI com a
> Definition of Done, as imagens multi-arch e o `docker compose` standalone com `/healthz`.
> Descoberta, sondagem, protocolo WSS e telas chegam nos próximos PRs.

## Componentes

| Diretório | O que é |
| :--- | :--- |
| [`server/`](server) | `asm-server` (Go): API, SPA embutida e, em breve, hub WebSocket dos agentes |
| [`agent/`](agent) | `asm-agent` (Go): coletor L2/L3 em `network_mode: host`, só com `NET_RAW` |
| [`web/`](web) | `asm-web`: SPA React + TypeScript + Tailwind (Vite) |
| [`proto/`](proto) | Contrato versionado agente ↔ servidor |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Arquitetura, ADRs e roadmap por marcos |

## Subir em modo standalone

Requer um **host Linux** com acesso L2 à rede monitorada (bare metal, VM em bridge ou
Raspberry Pi). No Docker Desktop (macOS/Windows) os containers sobem, mas o agente não
enxerga a LAN.

```bash
docker compose up -d --build
curl http://localhost:8080/healthz
# {"status":"ok","version":"dev","commit":"unknown","time":"..."}
```

A interface fica em `http://<host>:8080`. Variáveis úteis: `ASM_HTTP_PORT` (padrão 8080) e
`ASM_LOG_LEVEL` (`debug`, `info`, `warn`, `error`).

## Desenvolvimento

Veja [CONTRIBUTING.md](CONTRIBUTING.md) para o fluxo de PR, a Definition of Done e os
comandos `make`.

## Licença

[Apache 2.0](LICENSE).
