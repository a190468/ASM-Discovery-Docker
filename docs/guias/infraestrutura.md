# Guia da infraestrutura

Desenho da solução para quem precisa aprovar a instalação na rede do cliente: o que roda
onde, quais portas abrir, o que fica guardado e o que sai para a internet. O detalhe de
projeto, com as decisões (ADRs), está em [`../ARCHITECTURE.md`](../ARCHITECTURE.md).

---

## 1. Peças da solução

| Peça | Onde roda | O que faz |
| :--- | :--- | :--- |
| **asm-server** | Um container, em qualquer host Docker | Interface web (HTTPS), API, banco SQLite, regras de eventos e riscos, autoridade de certificados interna, assinatura dos comandos |
| **asm-agent** | Um container por local, num Linux **dentro** da rede monitorada | Descoberta dos aparelhos (ARP, mDNS, SSDP, NetBIOS, WS-Discovery), sondagem de portas, checagens de risco, teste da rede de visitantes |
| **Navegador** | Computador do técnico | Só a interface; nada é instalado |

O agente sempre **liga para o servidor** (conexão de saída). O servidor nunca abre conexão
para dentro da rede do cliente.

---

## 2. Desenho: uma rede só (standalone)

```mermaid
flowchart LR
    Tec["Técnico<br/>(navegador)"] -->|"HTTPS 443"| Srv

    subgraph Host["Host Linux na rede do cliente"]
        Srv["asm-server<br/>interface + API + SQLite"]
        Ag["asm-agent<br/>network_mode: host<br/>só NET_RAW"]
        Ag -->|"WSS + mTLS<br/>127.0.0.1:8443"| Srv
        Pol[/"policy.yaml<br/>(só leitura)"/] -.-> Ag
    end

    subgraph LAN["Rede do cliente"]
        R["Roteador"]
        D1["Computadores"]
        D2["Celulares"]
        D3["TV, câmeras, impressoras"]
    end

    Ag <-->|"ARP, mDNS, SSDP,<br/>NetBIOS, portas TCP/UDP"| LAN
```

- Servidor e agente no mesmo host; a porta 8443 escuta só em `127.0.0.1`.
- O navegador fala só com a 443. A 80 existe só para mandar quem digitou `http://` para a 443.

## 3. Desenho: servidor central com vários locais

```mermaid
flowchart TB
    Tec["Técnicos<br/>(navegador)"] -->|"HTTPS 443"| Proxy
    Proxy["Proxy HTTPS opcional<br/>(Caddy, nginx, Traefik)"] --> Srv

    subgraph Central["Servidor central (VPS, datacenter ou escritório)"]
        Srv["asm-server<br/>interface + API + SQLite<br/>CA interna + chave de comando"]
        Vol[("volume asm-server-data<br/>banco, certificados, chaves")]
        Srv --- Vol
    end

    subgraph LocalA["Local A: cliente Loja Centro"]
        AgA["asm-agent<br/>(Raspberry Pi)"]
        LanA["Aparelhos da rede A"]
        AgA <--> LanA
    end

    subgraph LocalB["Local B: cliente Escritório"]
        AgB["asm-agent<br/>(VM em bridge)"]
        LanB["Aparelhos da rede B"]
        AgB <--> LanB
    end

    AgA -->|"WSS + mTLS 8443<br/>conexão de saída"| Srv
    AgB -->|"WSS + mTLS 8443<br/>conexão de saída"| Srv
```

- A 8443 chega ao servidor **direto ou por passagem TCP**. Um proxy que abre o HTTPS no
  meio quebra o mTLS e a conferência do pin.
- Cada local é uma **rede** no servidor, reconhecida pelo MAC do roteador. Um agente pode
  atender mais de um roteador (por exemplo, duas VLANs).
- Sem link, o agente **continua varrendo** e guarda os resultados num buffer local (até 7
  dias ou 200 MB). Quando o link volta, manda tudo em ordem. Enquanto ele está offline, os
  aparelhos ficam como "desconhecido" em vez de "saiu da rede", para não gerar alarme falso.

## 4. Pareamento de um agente

```mermaid
sequenceDiagram
    autonumber
    actor Adm as Administrador do local
    participant UI as Interface web
    participant S as asm-server
    participant A as asm-agent (local novo)

    Adm->>UI: Agentes desta rede > Adicionar agente
    UI->>S: gerar convite (prazo 1 h, 24 h ou 7 dias)
    S-->>UI: .env.agent (URL, pin do servidor, convite de uso único)
    Adm->>A: copia o .env.agent e roda docker compose up
    A->>S: conecta em wss://servidor:8443 e confere o pin
    A->>S: entrega o convite + pedido de certificado
    S-->>A: certificado do agente + chave pública de comando
    Note over S: convite queimado (vale uma vez)
    A->>S: reconecta com mTLS (certificado próprio)
    S-->>A: política assinada (intervalo, portas, limites)
    loop a cada intervalo (padrão 10 min)
        A->>A: varre a rede, sonda portas
        A->>S: resultados (o servidor confirma cada um)
    end
```

## 5. Portas e fluxos

| De | Para | Porta | Protocolo | Para quê | Obrigatório |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Navegador | servidor | 443/tcp | HTTPS + WebSocket | Interface | Sim |
| Navegador | servidor | 80/tcp | HTTP | Só redireciona para a 443 | Não |
| Agente | servidor | 8443/tcp | WSS + mTLS | Comandos e resultados | Sim (em loopback no standalone) |
| Agente | aparelhos da LAN | ARP, 5353/udp, 1900/udp, 137/udp, 3702/udp | Descoberta | Achar os aparelhos | Sim |
| Agente | aparelhos da LAN | 94 TCP + 10 UDP (modo Rápido); mais nos modos Padrão e Profundo | Conexão simples, sem senha | Sondar portas | Sim |
| Agente | `api.ipify.org` | 443/tcp | HTTPS | IP público da rede | Não (desligado por padrão) |
| Servidor | internet | 443/tcp | HTTPS | NVD, CISA KEV, Anthropic, Shodan InternetDB, IEEE | Não; cada um só com a função ligada |

As portas publicadas mudam pelo `.env`: `ASM_HTTPS_PORT`, `ASM_HTTP_PORT`, `ASM_AGENT_PORT` e
`ASM_AGENT_BIND`.

### O que sai para a internet

A monitoração funciona **sem internet**. Cada consulta externa só acontece com a função
ligada e, nas que mandam dados, depois de o técnico ver o que vai sair:

| Destino | Quem | Quando | O que vai |
| :--- | :--- | :--- | :--- |
| `services.nvd.nist.gov` | servidor | Analisar aparelho; Firmware do roteador (após confirmar) | Só fabricante e modelo |
| `www.cisa.gov` | servidor | Junto da busca de Firmware ou de Prioridades, até 1 vez por dia | Nada (download do catálogo) |
| `api.anthropic.com` | servidor | Análise com Claude, com chave configurada | O texto aprovado na tela, sem IP nem MAC |
| `internetdb.shodan.io` | servidor | Com o consentimento do admin da rede em Riscos da rede | O IP público |
| `api.ipify.org` | agente | Com `internet_lookup_enabled: true` na política local | Nada (só a conexão) |
| `standards-oui.ieee.org` | servidor | Atualizar fabricantes (manual ou a cada 15 dias) | Nada (download) |
| `raw.githubusercontent.com` | servidor | Prioridades (após confirmar); reserva da IEEE e da CISA | Prioridades: só o código público das CVEs. Reserva: nada (download) |
| `epss.empiricalsecurity.com` | servidor | Prioridades (após confirmar) | Nada (download do arquivo inteiro) |

O comando para testar cada destino está no [README](../../README.md#acesso-à-internet-firewall).

---

## 6. Dados guardados

| Onde | Volume Docker | O que tem | Backup |
| :--- | :--- | :--- | :--- |
| Servidor | `asm-server-data` (`/var/lib/asm-server`) | `asm.db` (inventário, histórico, eventos, auditoria, usuários), CA interna, chave de comando, certificado HTTPS, chave mestra | **Sim, essencial.** Perder este volume obriga a parear todos os agentes de novo |
| Servidor (standalone) | `asm-bootstrap` | Material de pareamento do agente local | Não precisa; é refeito |
| Agente | `asm-agent-data` (`/var/lib/asm-agent`) | Certificado do agente, chave pública de comando, buffer de resultados ainda não confirmados | Não precisa; se perder, pareie de novo com um convite |
| Host do servidor | `deploy/server/tls/` | Certificado HTTPS próprio, se houver | Sim, se usar |
| Host do agente | `deploy/agent/policy.yaml` | Política local | Sim (ou mantenha no seu controle de configuração) |

Retenção: resultados brutos de varredura ficam 90 dias; a auditoria e o consumo da API,
2 anos (um job diário apaga o que passou disso e registra a limpeza); o histórico de cada
aparelho não expira; o texto enviado à Anthropic é apagado em 90 dias (fica só um resumo). Detalhes em [ARCHITECTURE §6.6](../ARCHITECTURE.md#66-retenção-e-purga-de-dados).

---

## 7. Fronteiras de segurança

```mermaid
flowchart LR
    subgraph Servidor["Servidor (pode ser central)"]
        S["asm-server<br/>sem capabilities<br/>sistema de arquivos só leitura"]
    end
    subgraph Agente["Host do agente (rede do cliente)"]
        G{"Política local<br/>policy.yaml"}
        X["Execução:<br/>descoberta, portas,<br/>riscos, scan ativo"]
        G -->|"dentro do permitido"| X
        G -->|"fora do permitido"| N["Recusa"]
    end
    S -->|"comando assinado<br/>(Ed25519) via mTLS"| G
```

- **O agente desconfia do servidor.** Todo comando vem assinado e passa pela política local
  antes de rodar. Fora de `allowed_cidrs`, dentro de `denied_cidrs`, acima dos limites ou com
  o Scan ativo desligado no host, o agente recusa, mesmo com assinatura válida. Assim, quem
  invadir o servidor não ganha uma porta aberta para todas as redes dos clientes.
- **Containers com o mínimo.** O servidor roda sem nenhuma capability e com o sistema de
  arquivos só leitura. O agente tem só `NET_RAW` (para o ARP) e `no-new-privileges`.
- **Acesso por papel e por rede.** Cada usuário tem um papel em cada rede: administrador,
  técnico ou só leitura. Quem não tem papel numa rede nem a vê. Toda ação importante vai para
  a auditoria, que ninguém consegue editar nem apagar antes de 2 anos.
- **Sessão.** A interface só funciona em HTTPS; o cookie de sessão é `HttpOnly`, `Secure` e
  `SameSite=Strict`, e cai por inatividade (padrão 30 min).
- **Segredos.** A chave da Anthropic fica cifrada no banco (AES-256-GCM). A chave mestra fica
  no mesmo volume por padrão; para separá-la dos backups do banco, use `ASM_MASTER_KEY_FILE`.

---

## 8. Topologias que não funcionam

| Situação | Por quê | O que fazer |
| :--- | :--- | :--- |
| Agente no Docker Desktop (macOS, Windows) | O container fica numa rede interna da VM do Docker | Linux de verdade, Raspberry Pi ou VM em bridge |
| VM do agente com rede em NAT | Mesma coisa: a VM não está na LAN | Mude a placa da VM para bridge |
| Proxy que termina TLS na 8443 | Quebra o mTLS e o pin | Passagem TCP (Caddy layer4, Traefik `tls.passthrough`, HAProxy `mode tcp`) |
| Agente só no Wi-Fi com isolamento de clientes | O roteador esconde os outros aparelhos | Cabo, ou Wi-Fi sem isolamento |
| Agente numa VLAN sem rota para as outras | ARP não atravessa roteador | Um agente por VLAN, ou o host numa porta *trunk* com uma subinterface por VLAN ([Instalação §4.5](instalacao.md#45-várias-vlans-com-um-agente-só)) |
