# Arquitetura — ASM-Discovery Docker & Web (base funcional v0.8.5)

Documento de arquitetura consolidado para a versão **Docker + Interface Web** do **ASM-Discovery**, tendo como referência funcional a versão v0.8.5. A paridade é atingida **por marcos**, começando por uma fatia vertical standalone (ver [§8](#8-roadmap-por-marcos-e-checklist-de-paridade)).

> **Revisão 2 (2026-12-17).** Esta versão incorpora a revisão de arquitetura: defesa do agente contra servidor comprometido, agente autônomo com buffer offline, RBAC por rede com auditoria, faseamento por marcos e ajustes no modelo de dados. O resumo das mudanças está em [§10](#10-registro-de-decisões-adr-e-changelog).

---

## 1. Decisões Arquiteturais Consolidadas

| Dimensão | Decisão | Impacto Arquitetural |
| :--- | :--- | :--- |
| **Topologia** | Híbrida (Servidor central ou local + Agentes remotos), com **protocolo interno único** mesmo no modo standalone | Desacopla a interface web/banco de dados do coletor de rede L2/L3 sem duplicar código entre modos |
| **Runtime dos Scanners** | Apenas containers Docker em **host Linux** com `network_mode: host` | Garante acesso direto a ARP, mDNS, SSDP, NetBIOS, ICMP e raw sockets sem NAT do Docker. Docker Desktop (macOS/Windows) **não** oferece L2 real e não é suportado para o agente |
| **Comunicação Agente ↔ Servidor** | WebSocket (`WSS`) outbound persistente, **mTLS (ou certificado do servidor fixado)**, protocolo versionado e **comandos assinados** | Funciona atrás de NAT/CGNAT sem abrir portas no cliente e impede que um servidor falso ou comprometido comande o agente livremente |
| **Autonomia do Agente** | **Agente agenda e executa localmente**; resultados vão para buffer local e são sincronizados ao reconectar | Queda do link não interrompe o monitoramento nem gera falsos "ausentes" |
| **Fronteira de Confiança** | O agente aplica **política local** (allowlist de sub-redes/alvos, limites, kill-switch do Scan Ativo) que o servidor não pode sobrescrever | O servidor deixa de ser ponto único de comprometimento de todas as redes de clientes |
| **Ciclo de Monitoramento** | Contínuo 24/7 no agente (configurável por site, política empurrada pelo servidor) | Gera eventos, alertas e snapshots diários automáticos (*visitas*) para Indicadores |
| **Teste de Rede de Visitantes** | Multi-modo: 2ª interface/VLAN/Wi-Fi no host **ou** agente efêmero na rede visitante + fallback manual | Contorna o fato do agente principal geralmente estar cabeado na LAN principal |
| **Autenticação Web** | Multi-usuário local com **papéis por rede** (`usuário × rede × papel`) e **log de auditoria** | Isola clientes entre si num cenário MSP e registra quem aprovou, verificou ou disparou ações intrusivas |
| **Banco de Dados** | SQLite (WAL mode) em volume persistente por padrão + abstração pronta para PostgreSQL | Implantação simples com 1 comando (inclusive em Raspberry Pi), sem travar escala futura |
| **Stack Tecnológica** | **Go** (Server + Agent) + **React / TypeScript / Tailwind CSS** (SPA). Justificativa em [ADR-001](#adr-001--go-em-vez-de-rust) | Imagens Docker leves (`amd64`/`arm64`), alta concorrência de rede e binário estático |
| **IA (Claude) & Privacidade** | Chave Anthropic configurável na UI (criptografada no DB) ou via env var; revisão prévia mantida | Mantém o controle rígido do que sai da rede local e estima custo por modelo (Haiku/Sonnet/Opus) |
| **Relatório A4 (Guia)** | Preview HTML na Web UI com CSS `@media print` (`@page A4`) + download `.html` autocontido | Mantém container leve sem headless Chromium (~400 MB) e preserva impressão/PDF idêntica |
| **Escopo Inicial** | **Marco 1 = fatia vertical standalone** (descoberta, portas, eventos, UI básica). Multi-agente, IA e Guia nos marcos seguintes. Sem importador do SQLite macOS v11 | Reduz o risco de "efeito segundo sistema" e entrega valor antes; schema já nasce preparado para múltiplos agentes, sites e usuários |

---

## 2. Visão Geral da Topologia e Componentes

A arquitetura separa o plano de controle/visualização (**`asm-server`**) do plano de coleta de rede (**`asm-agent`**). Em implantações em uma única rede local (homelab/escritório), ambos rodam no mesmo host Linux e conversam pelo **mesmo protocolo** usado no modo remoto. Em implantações multi-cliente, o `asm-server` fica centralizado e os `asm-agent` rodam nas redes dos clientes.

```mermaid
flowchart TD
    User["Técnico / Admin (Navegador Web)"] -->|HTTPS + WebSocket UI| Proxy["Reverse Proxy (Traefik / Caddy / Nginx)"]
    Proxy --> Server["asm-server (Go API + SPA + Política + SQLite WAL)"]

    subgraph ClienteA["Rede Cliente A (host Linux)"]
        AgentA["asm-agent (network_mode: host)<br/>Scheduler local + Buffer + Política local"]
        DevicesA["Dispositivos LAN A (VLAN 10, VLAN 20)"]
        GuestA["Rede Visitantes A (VLAN/Wi-Fi ou Container Efêmero)"]
        AgentA <-->|ARP / mDNS / SSDP / NetBIOS / TCP-UDP| DevicesA
        GuestA -.->|Teste de Isolamento| DevicesA
    end

    subgraph ClienteB["Rede Cliente B (host Linux)"]
        AgentB["asm-agent (network_mode: host)"]
        DevicesB["Dispositivos LAN B"]
        AgentB <-->|ARP / mDNS / SSDP / NetBIOS / TCP-UDP| DevicesB
    end

    AgentA -->|WSS outbound + mTLS + protocolo vN| Proxy
    AgentB -->|WSS outbound + mTLS + protocolo vN| Proxy
    GuestA -.->|Resultado via WSS/HTTPS<br/>token uso único, TTL curto| Proxy

    Server -->|CVEs por Fabricante/Modelo| NVD["NVD API (nvd.nist.gov)"]
    Server -->|Prompt Revisado / Active Scan| Claude["Anthropic API (Haiku / Sonnet / Opus)"]
    AgentA -->|Descobre o IP Público| Ipify["api.ipify.org"]
    Server -->|Só o IP público, com consentimento da rede| Shodan["Shodan InternetDB"]
    Server -->|Catálogo KEV: só download| KEV["CISA KEV (cisa.gov / GitHub cisagov)"]
    Server -->|Só o código da CVE, após confirmação| CVEREC["Registros CVE com SSVC da CISA (GitHub CVEProject)"]
    Server -->|Arquivo diário: só download| EPSS["EPSS / FIRST (epss.empiricalsecurity.com)"]
```

> **Onde cada consulta externa acontece (Privacidade & Precisão):**
> - **IP Público:** descoberto pelo **`asm-agent`** na ponta do cliente (`api.ipify.org`), garantindo que o IP consultado seja o da conexão real daquele site (e nunca o do servidor central/VPS). Só com `internet_lookup_enabled: true` na política local.
> - **Shodan InternetDB:** consultado pelo **`asm-server`** com o IP público que o agente trouxe, e só se o admin da rede consentiu (`inet_consent`, como na v0.8.5). Revisão 2.14: antes estava no agente; mudou para o agente só falar com o ipify e o servidor decidir, pelo consentimento auditado, se o IP sai.
> - **NVD & Anthropic API:** executados pelo **`asm-server`**, após higienização de IPs/MACs e (no caso de *Analisar aparelho*) aprovação explícita do texto editável na tela *"Revisar o que vai para a Anthropic"*.
> - **Firmware do roteador × CVE/KEV (revisão 2.38):** também no **`asm-server`**, e só depois que o técnico confirma a janela que mostra o que vai sair: o nome do modelo para o NVD e o download anônimo do catálogo KEV da CISA (decisão do André, 2026-12-20: "perguntar antes de sair"). A versão do firmware não sai; a comparação é local.
> - **Fila de prioridades (revisão 2.69):** no **`asm-server`**, e só depois que o técnico confirma a janela com o que vai sair: o código das CVEs da fila para o repositório público de registros CVE, e o download do EPSS e do KEV inteiros. Em que aparelho está a falha nunca sai.
> - **Lista para o firewall do cliente:** todos os destinos de saída, quem acessa, quando e com qual trava estão no README, em *Acesso à internet (firewall)* (revisão 2.39).

> **Pré-requisito de implantação:** o agente exige um host Linux com acesso L2 à rede monitorada (bare metal, VM em bridge ou Raspberry Pi). O `asm-server` pode rodar em qualquer host Docker.

---

## 3. Responsabilidades dos Módulos

### 3.1 `asm-server` (Go)
Contém a API REST, o servidor da SPA estática (`embed.FS`), o hub WebSocket de agentes e de UI, e toda a lógica de domínio:
- **Auth & RBAC por rede:** Login local, hashes Argon2id, sessões em cookies `HttpOnly` (token aleatório; o banco guarda só o SHA-256, para logout e desativação valerem na hora — decisão do Marco 1 no lugar de JWT, que exigiria lista de revogação). Papéis (`admin`, `technician`, `viewer`) são atribuídos **por rede** em `ROLE_BINDINGS` (`usuário × rede × papel`). Um papel global `owner` administra usuários e o próprio servidor. Toda consulta da API é filtrada pelas redes do usuário na camada `Repository`, e não só na UI.
- **Audit Log:** Registra em tabela *append-only* login, falhas de login, mudanças de papel, aprovação de aparelhos, checks do técnico, início/parada de *Scan Ativo*, envio de dados à Anthropic, emissão/revogação de tokens de agente e alterações de política. Cada entrada guarda ator, rede, ação, alvo, IP de origem e horário.
- **Site & Router Manager:** Gerencia *Redes* (clientes) e *Roteadores* (identificados pelo MAC do gateway). Um **Site** continua sendo o par `Rede · Roteador`. Quando um agente detecta um gateway com MAC desconhecido, nada é gravado até alguém dizer, na janela de autorização da varredura, que rede é aquela (rede separada, roteador trocado ou a mais; ver §3.3). Um agente pode cobrir **vários roteadores/VLANs** (ver `AGENT_SCOPES` em [§5](#5-modelo-de-dados-conceitual)).
- **Policy Publisher:** Mantém a política de cada site (intervalo de varredura, janela da sondagem diária, portas, regras) e a envia **assinada** ao agente. O servidor não agenda mais cada varredura: ele publica a política e o agente executa. *Varrer agora* e *Scan Ativo* continuam como comandos sob demanda, também assinados.
- **Ingestão & Reconciliação:** Recebe resultados ao vivo ou em lote (buffer reenviado após reconexão), deduplica por `scan_id` (idempotência) e processa na ordem do relógio do agente (`observed_at`), não na ordem de chegada.
- **Event & Alert Engine:** Compara o estado anterior com o novo scan:
  - Marca ausente após **2 varreduras consecutivas sem resposta** (~20 min), contando **apenas varreduras efetivamente executadas** pelo agente.
  - Distingue **agente offline** (sem heartbeat além do limite) de **aparelho ausente**: enquanto o agente estiver offline, os aparelhos daquele site ficam em estado *Desconhecido* e nenhum evento *Saiu da rede* é gerado. Um único alerta *Agente offline* substitui a enxurrada de ausências.
  - Detecta *Apareceu pela primeira vez*, *Voltou à rede*, *Saiu da rede*, *Porta abriu/fechou*, *MAC trocado*, *IP/Tipo mudou*, *Flapping* (amarelo) e *Não está na lista aprovada* (laranja).
  - Alimenta o histórico *append-only* do aparelho e a fila de avisos empilhados + painel do sino (24h / 7 dias).
  - **Implementação (Marco 1, `server/internal/inventory`)**, com as regras do `Inventory.xojo_code` da v0.8.5:
    - Cada `RESULT` é uma transação: o `result_id` entra em `results` (dedupe persistido) junto com tudo o que ele muda. O hub só manda `ACK` depois do commit; se a transação falha, nada fica gravado e o agente reenvia do buffer. Payload ilegível fica registrado e recebe `ACK`, para não prender o buffer.
    - Presença conta **rodadas executadas**: só escopo com ARP sweep ativo (`swept`) conta rodada perdida. Ausente na 2ª seguida; *Voltou* quando um ausente responde. O estado `new` dura até a próxima rodada em que o aparelho aparece. Rodada com `observed_at` anterior à última aplicada no roteador (buffer fora de ordem) fica registrada com `applied = 0` e não mexe em presença.
    - Agente sem mensagens por `OfflineAfter` (90 s): um único evento `agent_offline` em `NETWORK_EVENTS`, e os aparelhos `new`/`online` dos roteadores que ele cobre vão para `unknown`. Aparelho já ausente continua ausente. Ao reconectar, só as rodadas que chegarem (inclusive do buffer) mudam presença. Depois de um reinício do servidor, o prazo conta a partir do início do processo.
    - Identidade como o `FindAsset` do original: MAC; senão órfão sem MAC no mesmo IP (candidato único); senão, para MAC privado, mesmo nome mDNS e depois mesmo hostname entre aparelhos com MAC privado (candidato único, que não respondeu na rodada). **Vários IPs no mesmo MAC (decisão nova, 2026-12-21, `inventory/samemac.go`):** cada IP que respondeu na varredura é um aparelho (a v0.8.5 mantinha um só, que trocava de IP a cada resposta e escondia os demais da sondagem e dos riscos). O registro existente vai para o IP com o mesmo nome, depois para o mesmo IP, depois para o único par que sobrar (troca de IP); registro ausente não é reaproveitado. IP que só está na tabela ARP do kernel não conta quando outro IP do MAC respondeu. IP respondido por duas placas (`alt_macs` no `SCAN_RESULT`) fica com a placa que já era dele. MAC do gateway ou com mais de 8 IPs (proxy ARP) não é separado. A API marca os que dividem o MAC em `same_mac`. O MAC novo entra em `DEVICE_MACS` com `link_reason` (`orphan_ip`, `mdns_name`, `hostname`). Na dúvida, aparelho novo: duplicar é melhor que fundir aparelhos diferentes. Mesclar dois aparelhos existentes continua manual. **Várias placas na mesma máquina (decisão nova, 2026-12-21, `inventory/cards.go`):** quando duas placas respondem pelo mesmo IP na varredura (`mac_overlaps`), o app só sugere juntar; quem decide é o técnico. Com o sinal nos dois sentidos a sugestão sai na hora; num sentido só, depois de 3 varreduras e nunca com um MAC que responde por vários (repetidor) nem com o gateway. Resposta por outro MAC vista menos de 3 vezes, e que não se repete há 3 varreduras, não conta (conflito de IP na troca do DHCP). MAC igual não é motivo. O registro juntado tem uma placa principal (`devices.current_ip/current_mac`) e as outras em `device_cards`; se a principal cala, outra presente assume sem evento. Sondagem e riscos cobrem todos os IPs presentes, com o resultado somado: porta só é dada como fechada quando todas as placas presentes responderam à sondagem.
    - Eventos no histórico (`DEVICE_HISTORY`, *append-only* por trigger: sem `UPDATE` nem `DELETE`): `new`, `returned`, `absent`, `changed` (`ip`, `type`), `mac_changed`, `port_opened`, `port_closed`. Os textos são montados na exibição, no idioma ativo.
    - Portas como o `RecordPortRun`: aparelho sem sinal de vida na rodada é ignorado; TCP abre/fecha; UDP passa por `miss1` antes de fechar (o agente já manda o estado das 2 falhas; o servidor aplica a mesma regra se o agente perder o estado); porta que entrou agora na lista testada e aparece aberta num aparelho sem registro é gravada sem evento.
    - **Flapping não é gravado**, como no original: o pacote `timeline` agrupa na exibição (24 h ou 7 dias) IP alternando (≥ 2 trocas entre varreduras e trocas ≥ IPs distintos; as da mesma varredura viram a mudança líquida), porta abrindo e fechando (amarelo com N ≥ 3) e presença (≥ 4 saídas/voltas).
    - Tipo detectado: porta do `NetUtil.Classify` (`server/internal/classify`, regras da v0.8.5). Serviços acumulam entre rodadas e campo vazio não apaga o anterior, para o tipo não oscilar. **Decisão nova:** empate vai para o primeiro tipo pontuado (no original o empate dependia da ordem de um `Dictionary` e era indefinido). **Decisões novas (2026-12-22):** (1) entre "Computador" e "Computador ou NAS" o tipo anterior fica, sem evento, porque a diferença vinha de um sinal UPnP que nem sempre chega; (2) quando vence um tipo genérico ("Apple (iPhone, iPad ou Mac)" ou o de MAC privado), o modelo da Apple decide, lido também dos campos `am` e `rpmd` do mDNS; sem modelo, 5000, 7000 e 137/udp abertas indicam "Computador (Mac)"; (3) um Mac não volta a tipo genérico. Na v0.8.5 o Mac ficava em "Celulares e tablets".
- **Aparelhos autorizados (Marco 3, `server/internal/inventory/approval.go`)**, com as regras do `Inventory.xojo_code` da v0.8.5 (`ApproveAll`, `SetApproval`, `SyncApproval`, `MergeSuggestions`, `MergeAssets`, `RejectMerge`):
  - *Aprovar todos os atuais* grava a fotografia da rede (`BASELINES`: data, cliente, técnico, nota) e autoriza todo aparelho não mesclado, menos os não reconhecidos e o próprio agente (o "Este Mac" do original). Sem essa aprovação nada vira "fora da lista".
  - Depois de cada varredura aplicada, todo aparelho presente sem situação na lista vira `pending`, com evento no histórico e achado médio `not_approved`. *Não reconheço* abre achado alto; *Autorizar* (pede nome e responsável) e *Retirar* resolvem.
  - Sugestão de mesclagem: registro com MAC privado × registro antigo que tem ou teve MAC privado e sumiu antes de o novo aparecer, com pontos por nome mDNS/NetBIOS (4), nome detectado (2), fabricante, modelo, tipo, portas e IP (1 cada); só sugere. *Mesclar* junta o novo no antigo (o antigo fica com nome, responsável, aprovação e histórico, e passa a ter IP, MAC, portas e presença do novo; o novo fica com `merged_into` e o histórico dele aparece no do antigo). *São diferentes* grava o par em `MERGE_REJECTS`.
  - Ação `devices.approve`: só `admin` da rede. Toda decisão vai para o `AUDIT_LOG` (`approval.baseline`, `device.approval`, `device.merge`, `device.merge_reject`).
  - Ação `network.manage`: só `admin` da rede; por ora, renomear a rede pelo seletor da barra superior (`PUT /api/networks/{id}`, auditado como `network.rename`).
- **Editar aparelho (`server/internal/inventory/edit.go`, `PUT /api/devices/{id}`)**, como a janela *Edit* da v0.8.5: nome, tipo, cômodo, responsável, compra (AAAA-MM; a API também aceita MM/AAAA), notas, criticidade para a empresa (`criticality`: `high`, `medium`, `low` ou vazio = não informada) e o que para se o aparelho parar (`impact`), e o estrago se os dados dele vazarem (`leak`, mesmos níveis) e que dados são (`leak_data`); os textos têm até 200 caracteres e são apagados junto com o nível. Campo vazio apaga o valor do usuário e a lista volta a mostrar o detectado. Pede a ação `scan.run` na rede (admin e technician). Cada campo que muda vira evento `edited` no histórico do aparelho (a linha do tempo não mostra) e a requisição vai para o `AUDIT_LOG` como `device.edit`, com o antes e o depois de cada campo. Na interface, o histórico abre com a ficha do aparelho no topo e o botão *Editar informações*.
- **Security & Guide Engine:** Calcula os achados do *Centro de Riscos*, o semáforo do *Roteador*, os 5 gauges de *Indicadores* (incluindo barra roxa ao mudar versão do motor de checagem), os 6 passos e 10 critérios do *Guia do Técnico* (validade de 30 dias) e gera o payload do relatório A4.
  - **Motor do Guia do técnico (Marco 4, PR 2, `server/internal/inventory/guide.go`):** recalcula a cada leitura as 6 etapas e os 10 critérios com as regras do `GuideState` da v0.8.5 (extração em `xojo-v085/guia.md`). Os critérios são: DHCP ≥ 95%, nome e responsável, nenhum alto/médio, internet, serviços perigosos, sondagem, senhas (confirmação à mão por 30 dias), aparelhos aprovados, roteador conferido e visitantes isolados. Cada critério é `ok`, `pending` ou `confirm` e já sai com título e detalhe em PT e EN. "Online" é novo ou online, sem contar o próprio agente. "Nome" é o nome dado pelo técnico, não o detectado (como no original). A etapa 5 (Claude) é opcional e sempre ok, como no original; desde o Marco 5 (PR 5) mostra se a análise com Claude está ligada (`ai.enabled`) e quantas análises e scans ativos deram certo na rede nos últimos 30 dias, com atalhos para os Ajustes e o Analisar aparelho. Etapas de 1 a 5 podem ser puladas com motivo enquanto não estão ok (`settings` `guide_skip.<rede>`). A marcação das senhas fica em `guide_mark_senhas.<rede>`. *Concluir verificação* exige motivo se houver critério pendente e grava em `GUIDE_RUNS` técnico, cliente/local, resultado, pendências, motivo e a **foto** (etapas com os pulos, critérios e borda da rede). Depois apaga os pulos. O relatório A4 imprime essa foto, não o estado do momento (decisão do André, 2026-12-19). A verificação vale 30 dias, e o selo fica `ok` ou `expired`. Rotas: `GET /api/networks/{id}/guide`, `PUT …/guide/skip`, `PUT …/guide/passwords`, `POST …/guide/conclude` (ação `guide.run`), `GET …/guide/runs` e `GET …/guide/runs/{id|latest}`.
- **Analisar aparelho (Marco 5, PR 2, `server/internal/ai/{analysis,nvd,prompt}.go`):** cada análise é uma sessão em memória no servidor (some após 2 h sem uso ou num reinício). Ao abrir, o servidor monta o dossiê do aparelho sem MAC, IP nem nomes (tipo, fabricante, modelo, servidor SSDP lido das últimas varreduras, serviços, portas) e faz até 4 buscas no NVD só com fabricante e modelo (`keywordSearch`, intervalo de 6,5 s entre buscas, cache de 7 dias em `NVD_CACHE`). Fica com as 30 CVEs mais graves e monta o texto dos 3 níveis (Rápida: Haiku, 10 CVEs; Padrão: Sonnet, 20; Profunda: Opus, 30). Na tela *Revisar o que vai para a Anthropic* o técnico escolhe o nível, pode editar o texto, vê o aviso de dado privado (identificadores do aparelho, cara de MAC ou de IP privado; não bloqueia) e as instruções fixas. O servidor manda **exatamente** o texto aprovado (`output_config.format` com o esquema da v0.8.5, `fallbacks: "default"` em Padrão e Profunda), descarta resposta sobre CVE que não estava no texto e grava em `VULN_ANALYSES`, no histórico do aparelho (origem `analysis`, tipo `analyzed`) e na auditoria (`ai.analyze`). Envio que falhou (recusa, corte, erro HTTP) também fica gravado como `failed` e auditado, porque o texto saiu; não entra no histórico. Ação `ai.analyze` (admin e técnico). Rotas: `POST /api/devices/{id}/analysis`, `GET|DELETE /api/ai/analyses/{sid}`, `POST /api/ai/analyses/{sid}/send`, `GET /api/devices/{id}/analyses` e `GET /api/analyses/{id}`.
- **Claude Orchestrator:** Busca CVEs na NVD, monta o prompt no idioma ativo (`PT`/`EN`) com detector local de dados privados (IPs privados, MACs, hostnames), envia para a Anthropic, estima custo por tokens/modelo e coordena o loop de até 15 passos do *Scan Ativo* delegando cada verificação de rede ao `asm-agent`, que pode recusá-la pela política local.
  - **Scan ativo (Marco 5, PR 4):** `server/internal/ai/active.go` roda o laço com o Claude como tarefa no servidor, uma por aparelho (no máximo 8 guardadas por 2 h). Modelo do scan (`claude-opus-5-5`, esforço alto, `fallbacks: default`), prompt PT/EN da v0.8.5, 4 ferramentas com portas (37) e caminhos (12) em `enum`; o servidor confere tudo de novo antes de mandar ao agente e bloqueia `http_get` na 9100. Resultados vão ao Claude dentro de `<resultado_do_aparelho nao_confiavel>`, com IP e MAC trocados por `[IP]`/`[MAC]` também no servidor (segunda barreira). `server/internal/control/active.go` envia o `EXEC_ACTIVE_CHECK` ao agente que cobre o IP e espera o `RESULT kind=active_check` ou o `CMD_ACK` recusado (25 s). O servidor publica a política com `active_scan_enabled: true`; quem decide é o kill-switch local, que o agente informa no `HELLO`. Rotas: `GET/POST /api/devices/{id}/active-scan` e `POST /api/devices/{id}/active-scan/stop`. Custo pelo modelo que respondeu, gravado em `api_usage` (Consumo API).
- **Secrets Vault:** Criptografa a chave da Anthropic com `AES-256-GCM`, com a chave de cifra derivada por HKDF-SHA256 de uma chave mestra (`server/internal/crypto/vault.go`). A chave mestra vem, nesta ordem, de `ASM_MASTER_KEY_FILE` (arquivo, recomendado), `ASM_MASTER_KEY` (32 caracteres ou mais) ou de um arquivo gerado pelo servidor em `<dados>/keys/master.key` (0600). A chave da API fica em `SETTINGS` (`ai.key`, cifrada com o propósito como dado associado) e nunca volta para a tela, só mascarada (`sk-ant-…1234`). Se não houver chave guardada, vale `ANTHROPIC_API_KEY` do ambiente. Só o `owner` liga a análise (`ai.enabled`), guarda ou apaga a chave; qualquer papel pode testá-la (`GET /v1/models`, sem custo). Limitação em [§6.4](#64-limitação-do-asm_master_key).
- **Consumo da API:** cada chamada ao Claude grava uma linha em `API_USAGE` (tipo análise ou scan, rede, aparelho, modelo que respondeu, tokens e custo estimado pela tabela de preços de `server/internal/ai/levels.go`). A tela *Consumo API* soma o mês corrente (horário do servidor) e mostra os 5 últimos usos; o `owner` vê todas as redes, os demais só as suas. Chamadas que não chegaram a responder (0 tokens) não contam.
- **Retenção & Purga:** Job diário aplica a política de retenção (ver [§6.6](#66-retenção-e-purga-de-dados)).

### 3.2 `asm-agent` (Go — Container Linux `network_mode: host`)
Container leve (`scratch`/`distroless`, multi-arch `linux/amd64` e `linux/arm64`) com **apenas `CAP_NET_RAW`**:
- **Local Scheduler & Buffer:**
  - Executa varreduras e sondagens conforme a última política válida recebida, **mesmo sem conexão** com o servidor.
  - **Implementação:** `agent/internal/scheduler/`. Varre ao iniciar e depois a cada `scan_interval_seconds` da política (parâmetro *Intervalo da próxima varredura* em Ajustes > Parâmetros: padrão 10 min, o "10 min" da v0.8.5, de 5 min a 24 h; vale para todas as redes e, ao mudar, a `POLICY` é reenviada na hora aos agentes conectados, que recontam a próxima a partir da última varredura), com as sub-redes das interfaces que a política local permite. O relógio recomeça a cada varredura, inclusive a pedida pelo "Varrer agora". A atividade (`idle`, `scanning`, `probing`) e a próxima varredura vão no `HEARTBEAT`, e um extra sai a cada mudança, para o cartão de Monitoramento. O servidor dispara a sondagem de portas depois de qualquer varredura recente (até 15 min), pedida ou automática. O interruptor "Repetir a cada 10 min" da barra superior (como na v0.8.5, padrão ligado) é gravado por rede no servidor (`settings`, chave `auto_scan.<rede>`, com registro em `audit_log`) e chega ao agente como `auto_scan_paused` na `POLICY`, reenviada na hora aos agentes conectados e na reconexão. Pausado, o agente só varre quando pedido; ao religar, varre na hora. A última escolha fica na pasta de dados do agente (`auto-scan-paused`), então ele não varre ao ligar com a repetição desligada, nem sem conexão com o servidor. Fica por rede, e não por usuário, porque quem varre é o agente: um usuário não pode desligar a varredura só para si. Entram os aparelhos novos, os com IP novo e os sem sondagem há 24 h.
  - Grava cada resultado num buffer local SQLite em volume dedicado (`modernc.org/sqlite`, WAL com `synchronous=FULL`), com `result_id` único e `observed_at`. Limite configurável (padrão: 7 dias ou 200 MB, descartando os mais antigos primeiro e registrando a perda).
  - Ao reconectar, envia o buffer em ordem, lendo em páginas (sem carregar tudo na memória), e só apaga após ACK do servidor. O contador de descartes fica no próprio banco e sobrevive a reinícios.
  - Envia heartbeat a cada 30 s quando conectado.
- **Autorização da varredura** (`agent/internal/scanauth`, `discovery.LocalNetworks`): antes de varrer, o agente só descobre em que rede está (consulta ARP apenas ao gateway) e informa as redes no `HEARTBEAT` (`networks`, chave = MAC do gateway ou `subnet:<cidr>`). Ele só varre, sonda e verifica as redes cuja chave está em `scan_auth.networks` da `POLICY` assinada. A lista fica na pasta de dados (`scan-auth.json`) e vale também sem conexão; sem lista gravada, nada é varrido. Uma VLAN sem resposta não para as autorizadas. Ordem para rede não autorizada é recusada com `not_authorized`. Servidor anterior a esta função não manda `scan_auth`, e o agente varre como antes. `asm-agent scan <faixa>` no terminal é ação explícita de quem está no host e não passa por esta trava.
- **Local Policy Guard (fronteira de confiança):** Ver [§6.2](#62-defesa-do-agente-contra-servidor-comprometido). Toda ordem do servidor passa por aqui antes de executar.
- **Discovery Collector:**
  - Lê tabela ARP do kernel (`/proc/net/arp` / netlink) + ARP sweep ativo leve em **cada sub-rede do escopo do agente** (interfaces físicas ou VLAN `802.1Q` já configuradas no host). Interfaces de container e virtualização do próprio host (`docker0`, `br-<id>` das redes do compose, `veth*`, `virbr*`, `cni*`…) ficam de fora: nelas só há o host e containers, não aparelhos da LAN (`proto.IsVirtualInterface`; o servidor também descarta escopos dessas interfaces vindos de agentes antigos).
  - Ouve anúncios passivos/ativos de **mDNS/Bonjour** (`5353/udp`), **SSDP/UPnP** (`1900/udp`), **NetBIOS** (`137/udp`) e **WS-Discovery** (`3702/udp`).
  - Resolve fabricante pelo prefixo MAC usando base OUI embutida (atualizável via UI com `oui.txt`/`oui.csv` sincronizado do servidor).
  - Detecta MAC privado/aleatório (bit LAA — *Locally Administered Address* no primeiro octeto) e coleta sinais auxiliares de identidade (hostname mDNS/DHCP, nome NetBIOS, UUID UPnP) para o servidor agrupar MACs no mesmo aparelho lógico.
  - **Implementação (Marco 1):** `agent/internal/discovery/`, disparada pelo `RUN_SCAN` e devolvida como `SCAN_RESULT` (formato em [`proto/README.md`](../proto/README.md)). O ARP sweep usa `AF_PACKET` (única operação que exige `NET_RAW`), ~500 pacotes/s, até 2 passadas (a 2ª só para quem não respondeu). mDNS, SSDP, NetBIOS e WS-Discovery são **consultas ativas a partir de porta UDP efêmera**, com resposta unicast (mDNS em *legacy unicast*, RFC 6762 §6.7; NetBIOS como `NBSTAT` unicast para cada IP vivo): o agente não escuta 5353 (evita disputar com o avahi do host) nem 137 (porta privilegiada). A escuta passiva de anúncios fica para quando o scheduler local existir. Como no original, a descoberta também faz o **mDNS direto** (consulta PTR reversa unicast para `ip:5353` de cada aparelho vivo), pergunta pelos 32 tipos de serviço da lista `CommonServiceTypes` da v0.8.5 (8 por pacote), busca o **XML de descrição UPnP** do `LOCATION` do SSDP (só `http`, só no mesmo IP que respondeu, 3 s, 256 KB, sem redirecionamento nem proxy, até 8 em paralelo; lê `friendlyName`, `manufacturer`, `modelName`, `modelNumber`, `deviceType`) e mede o **tempo de resposta** (`rtt_ms`) pela primeira resposta ao NBSTAT ou ao mDNS direto. Só IPv4. Nada fora dos CIDRs do comando é sondado ativamente nem entra no resultado; o MAC do gateway pode vir da tabela ARP do kernel (leitura passiva) mesmo com o gateway fora dos alvos. Sem `NET_RAW`, a varredura segue só com as fontes passivas e as consultas UDP, e devolve `swept: false` com um aviso.
  - **Base OUI embutida:** MA-L, MA-M e MA-S da IEEE, no pacote `proto/oui` (compartilhado: o agente resolve o fabricante na varredura e o servidor resolve de novo ao gravar, com a base dele). Um workflow semanal (`.github/workflows/oui-update.yml`) baixa os CSVs da IEEE, usa o pacote `oui-data` (BSD-2-Clause) como alternativa, valida a base nova e abre um PR quando ela muda. Assim cada imagem sai com a base do momento do build. Em tempo de execução, o *Atualizar fabricantes* da interface troca a base do servidor (ver §3.3). Fonte, licença e validação em `proto/oui/data/README.md`. MAC com bit LAA não recebe fabricante.
- **Controlled Port Prober:**
  - Testa as **94 portas TCP** e **10 serviços UDP** definidos no Apêndice A do manual.
  - Rate-limit idêntico ao original para não travar IoT/lâmpadas: testa 1 porta por vez entre os dispositivos e limita a **no máximo ~6 conexões simultâneas por aparelho**.
  - Regra UDP: envia payload específico do serviço e só marca como *"parou de responder"* após **2 sondagens seguidas** sem resposta.
  - **Implementação (Marco 1):** `agent/internal/prober/`, disparada pelo `PROBE_PORTS` (assinado) e devolvida como `RESULT` de `kind: probe` (o `PROBE_RESULT`), com `PROBE_PROGRESS` efêmero (fora do buffer) a cada ~2 s para a UI. Formatos em [`proto/README.md`](../proto/README.md).
    - **Catálogo:** `agent/internal/prober/catalog.yaml`, embutido no binário, com porta, serviço, justificativa e, no UDP, o payload. É a lista **oficial** do Apêndice A do Manual do usuário v0.8.5 (igual a `NetUtil.HomeTCPPorts` e `PortProber.UDPPorts` do projeto Xojo), com os mesmos payloads UDP do original. Os payloads são **modelos montados na hora** (`agent/internal/prober/payload.go`), como no original: ids aleatórios em DNS, NetBIOS, mDNS e CoAP (`{rand:N}`), carimbo aleatório no NTP, `uuid` novo no WS-Discovery, IP do alvo no `HOST` do SSDP, IP/porta locais e `tag` aleatória em `Via`/`From`/`Contact` do SIP; o SNMP manda os dois pacotes do original na mesma tentativa (descoberta SNMPv3 e GetRequest v2c `public`). Marcador desconhecido derruba o carregamento do catálogo. Trocar a lista é editar só esse arquivo (o teste confere 94 + 10 e a presença das portas das regras de risco). A versão do catálogo vai em cada `PROBE_RESULT`.
    - **Ritmo:** despacho "porta por porta" (cada porta em todos os aparelhos antes da próxima), no máximo `max_concurrent_conns` sondagens simultâneas por aparelho (padrão 6, da política efetiva) e 32 no agente (como o original). Timeouts de 1,5 s (TCP) e 2,5 s (UDP, com 1 reenvio aos 0,9 s, como o original); uma sondagem por vez por agente; teto de 20 min.
    - **TCP:** `connect()` simples, sem enviar dados: aberta, fechada (RST) ou filtrada (sem resposta). O resultado traz as abertas e a contagem das demais.
    - **UDP:** o payload sai de uma porta efêmera e vale qualquer resposta vinda do IP do aparelho (SSDP e WS-Discovery às vezes respondem de outra porta). A regra das 2 falhas segue o original (`Inventory.RecordPortRun`): só conta falha quando o aparelho deu sinal de vida na rodada (alguma TCP aberta ou recusada, ou algum UDP respondeu); aparelho mudo, dormindo ou fora, é ignorado e sai com `responsive: false`. 1 falha seguida mantém `open` com `misses: 1`; a 2ª vira `stopped_responding`, é reportada uma vez e esquecida. Serviço que nunca respondeu não aparece. O estado fica em SQLite (`probe_state.db` no volume do agente), sobrevive a reinícios, é **por aparelho** (MAC lido do cache ARP do kernel depois da rodada; IP só quando o MAC não aparece) e expira após 30 dias sem resposta.
    - **Política:** alvos IPv4 dentro de `allowed_cidrs`, fora de `denied_cidrs`, até `max_targets_per_cmd`; portas fora de `allowed_ports` são puladas e listadas em `skipped`. O servidor só pede um subconjunto do catálogo. O kill-switch do Scan Ativo **não** se aplica: a sondagem é coleta de base, também disparada pelo scheduler local (§4.1).
    - **Privilégios:** nenhum. TCP connect e UDP de porta efêmera não exigem capability; o `NET_RAW` continua sendo só da descoberta.
    - Validação manual em LAN: `asm-agent probe <ip|cidr>` e o checklist em `docs/discovery-lan-checklist.md`.
    - **Modos (§3.2.1, 2026-12-20, pedido do André):** o `PROBE_PORTS` leva `mode` (`quick`, `standard` ou `deep`; vazio = `quick`, como agentes antigos) e cada porta do catálogo tem `mode`. Cada modo inclui o anterior:
      - **Rápido** (`quick`): as 94 TCP e 10 UDP do Apêndice A. É o que a sondagem automática pós-varredura usa, sempre.
      - **Padrão** (`standard`): + 153 TCP (câmeras/DVR, centrais de alarme, ponto/catraca, impressoras, NAS e mídia, casa inteligente, ONT/operadora, bancos e serviços expostos, automação industrial) e 4 UDP só de leitura (TFTP 69 pedindo arquivo inexistente, IPMI 623 ping RMCP, SQL Server Browser 1434, descoberta Ubiquiti 10001). Total 247 TCP e 14 UDP.
      - **Profundo** (`deep`): + todas as TCP de 1 a 1024 (`deep_ranges` no catálogo; porta sem descrição vira `tcp-<n>`). ~1.240 TCP. Teto de 45 min no agente (20 min nos outros) e 50 min de "sondagem em andamento" no servidor.
      - Tempo estimado em 25 aparelhos: 1-2, 2-5 e 5-15 min. O que pesa é aparelho com firewall (cada porta espera 1,5 s); o limite de 6 conexões por aparelho e o `allowed_ports` valem em todos os modos. A janela avisa quando o Profundo é pedido para todos os aparelhos.
      - O servidor só atualiza as portas que a rodada testou, e a lista de "portas já testadas" (que faz a primeira abertura de uma porta nova entrar sem aviso) passa a ser a **união** das rodadas: um Rápido depois de um Profundo não fecha nem "renova" as portas extras. O modo vai no `PROBE_RESULT`, no log da sessão e na auditoria `probe.requested`.
      - Na janela *Sondar portas*, o "?" ao lado de *Quantas portas* abre *Portas de cada modo* (opção C escolhida pelo André): abas por modo, busca por número, nome ou grupo, e o modo em que cada porta entra. A lista vem de `web/src/probePorts.json`, gerado do `catalog.yaml` (campo `group` por porta); o teste `TestWebPortList` do agente falha se os dois divergirem (`go test ./internal/prober -run TestWebPortList -update-web` regrava).
- **Risk & Router Inspector:**
  - Executa checagens sem senha e sem exploit apenas nas portas abertas: Telnet (`23`, `2323`), ADB (`5555`), SMBv1 (`445`), FTP (`21`), UPnP IGD (XML/SOAP do roteador + portas mapeadas), SNMP community `"public"` (`161/udp`), Painel Admin HTTP (busca campo `<input type="password">` sem TLS), TLS 1.0 ou certificado expirado (`443`, `8443`, `9443`, `5001`).
  - Checagem de DNS entregue pelo DHCP/roteador vs. esperado e painel HTTP/HTTPS do roteador.
  - Consulta opcional ao IP público via `api.ipify.org` e portas abertas na internet via Shodan InternetDB.
  - **Implementação da verificação do roteador (Marco 3, PR 2):** `agent/internal/router/`, disparada pelo `ROUTER_CHECK` (assinado, só leitura) e devolvida como `RESULT` de `kind: router` (o `ROUTER_RESULT`), com as regras do `RouterChecker` da v0.8.5. O gateway precisa estar em `allowed_cidrs` e ser a rota padrão de uma interface do host. M-SEARCH IGD unicast para `gateway:1900` (2 envios, 1 s, prazo 3 s, só resposta do próprio gateway), XML de descrição só no IP do gateway, SOAP só `GetExternalIPAddress` e `GetGenericPortMappingEntry` (0 a 63; HTTP 500/erro 713 = fim). `allowed_ports` vale para a 1900 e para as portas do `LOCATION` e do `controlURL`; o kill-switch do Scan Ativo não se aplica. DNS: o `resolv.conf` do host (o Docker copia o do host em `network_mode: host`; `/run/systemd/resolve/resolv.conf` é lido antes; o `make up` monta essa pasta quando o host usa systemd-resolved, por `ASM_RESOLVED_DIR`) e o PTR de cada servidor, 1 s. Diferença do original: o macOS separava o DNS entregue pelo DHCP do DNS do sistema; no container só há o `resolv.conf`, então o achado `dns_unknown` sai com confiança média (`medium`). IP público por `https://api.ipify.org` só quando o servidor pede **e** a política local tem `internet_lookup_enabled: true` (padrão `false`). O servidor grava a última verificação por roteador (`router_checks`), classifica o DNS na leitura (roteador, rede local, esperado pelo técnico em `routers.expected_dns`, resolvedor conhecido, provedor pelo PTR, desconhecido) e abre/resolve os achados `upnp_map` (por regra habilitada; alta se a porta interna é de risco) e `dns_unknown` no aparelho do gateway. Regras UPnP só são resolvidas quando a lista foi lida até o fim (`maps_done`). API: `GET /api/networks/{id}/router` e `POST /api/networks/{id}/router/check` (`scan.run`, auditado como `router.check_requested`). A tela Roteador entrou no PR 4 (§3.3). Validação manual: `asm-agent router [-public-ip] [gateway]`.
  - **Implementação do Centro de Riscos (Marco 3, PR 3):** `agent/internal/risk/`, disparada pelo `RISK_CHECK` (assinado) e devolvida como `RESULT` de `kind: risk` (o `RISK_RESULT`), com as regras do `RiskChecker` da v0.8.5. O servidor monta a fila só com as portas que a sondagem já achou (aparelhos presentes, IPv4 privado, fora o próprio agente): telnet 23/2323, ftp 21, adb 5555, smb1 445 (Negotiate só com "NT LM 0.12"), painel HTTP nas 12 portas web, TLS nas 4 portas HTTPS (validade do certificado e se aceita TLS 1.0), SNMP `public` na 161/udp e UPnP IGD na 1900/udp ou no gateway. Paralelismo 6, prazos do original, sem senha e sem exploit. O agente só relata fatos (conectou, recusou, anúncio, cabeçalhos, certificado); gravidade, confiança e textos ficam no servidor. `allowed_ports` vale (porta fora vira `skipped`); o kill-switch do Scan Ativo não se aplica. Checagem que só deu timeout não conta como verificada (o achado aberto fica); UDP calado conta. O IP público vem junto quando o servidor pede e a política local deixa.
  - **Implementação do teste da rede de visitantes (Marco 3, PR 6):** `agent/internal/isolation/`, disparada pelo `ISOLATION_TEST` (assinado) e devolvida como `RESULT` de `kind: isolation` (o `ISOLATION_RESULT`). O agente precisa de uma 2ª interface (Wi-Fi USB, cabo ou VLAN) conectada na rede de visitantes e listada em `guest_interfaces` na política local; essa interface sai da varredura e do `allowed_cidrs` automático. Para não depender de rotas no host com duas redes, o agente monta os quadros à mão por AF_PACKET (só `NET_RAW`): ICMP echo e SYN para o MAC do roteador de visitantes, ou direto por ARP quando o alvo está na mesma faixa. Alvos, como na v0.8.5: o roteador principal (portas 80 e 443) e até 60 aparelhos da rede principal com IP conhecido, cada um com até 3 portas TCP abertas na última sondagem. O servidor compara a faixa e o MAC do roteador com os da rede principal (mesma faixa com outro roteador é permitido com aviso; mesma faixa e mesmo roteador, como no Deco, exige o nome do Wi-Fi de visitantes, que precisa bater com o SSID lido pelo agente, porque só ele separa essa rede da principal). Na mesma faixa, responder ao ARP com um MAC conhecido do aparelho já é vazamento; o roteador comum às duas redes não conta. Recusa de TCP (RST) não conta como resposta, porque firewalls respondem RST em nome do aparelho. O servidor grava cada teste em `ISOLATION_TESTS` e abre ou resolve o achado `guest_leak` (alto) no gateway principal. Aparelho fora do ar que não respondeu não conta como bloqueado: vale a conferência por ARP pela rede principal na hora do teste e, sem ela, o último scan. API: `GET /api/networks/{id}/isolation`, `POST .../isolation/test` (`scan.run`, auditado como `isolation.test_requested`) e `PUT .../isolation/not-applicable` (`isolation.not_applicable`). Validação manual: `asm-agent isolation [ip[:porta,porta]...]` (sem argumentos só detecta a interface).
- **Active Scan Executor:** Recebe comandos da *lista fixa* escolhida por Claude (banner grab, HTTP GET sem login, teste de porta), **valida assinatura, alvo e tipo contra a política local**, aplica timeout rígido e sanitiza IPs/MACs locais antes de devolver ao servidor. Recusa tudo se o kill-switch local estiver ativo.
  - *Implementado no Marco 5, PR 3 (`agent/internal/active`):* `tcp_connect` (abre e fecha, 2,5 s), `banner_grab` (conecta e só lê, até 1 KB, 3,5 s) e `http_get` (GET sem login nem cookie, sem seguir redirecionamento, sem proxy, aceita certificado autoassinado com `https`, 8 s; título, 5 cabeçalhos e até 1.500 caracteres do corpo). O caminho do `http_get` precisa estar na lista fixa do agente (`proto.ActiveHTTPPaths`, a `ActiveScan.AllowedPaths` da v0.8.5), que o servidor não amplia, e o `http_get` nunca vai à porta 9100 (impressão crua). O guard confere isso junto com kill-switch, alvo e porta; o executor repete as duas travas. Tudo que vem do aparelho sai como ASCII imprimível, com IPv4 trocado por `[IP]` e MAC por `[MAC]` (`ACTIVE_CHECK_RESULT` em `proto/README.md`). CLI de teste: `asm-agent active [-https] <ip> <check> <porta> [caminho]`.
- **Self-Update:** Ver [§6.5](#65-versionamento-do-protocolo-e-atualização-do-agente).
- **Guest Isolation Tester:**
  - *Modo Interface Secundária:* executa ping + até 3 portas abertas por aparelho + página do roteador principal fazendo bind na interface/VLAN/Wi-Fi visitante configurada no host Linux.
  - *Modo Agente Efêmero:* executa comando único (`docker run --rm --network host ... guest-test --token <token>`) a partir de um laptop ou VM Linux temporariamente conectado no Wi-Fi de visitantes; recebe a lista de alvos do servidor, testa alcançabilidade (comparando MAC quando a faixa de IP colide) e envia o resultado `Isolada` / `Vaza N aparelhos` / `Inconclusivo`. O token é **de uso único com TTL curto** (padrão 15 min) e restrito ao escopo `guest-test` daquela rede.

### 3.3 `asm-web` (React + TypeScript + Tailwind CSS)
SPA responsiva com layout fiel às 5 áreas do aplicativo original:
- **Barra Lateral:** Visão Geral (*Aparelhos*, *Indicadores*, *Histórico*, *Sondar portas*), Análise com IA (*Analisar aparelho*, *Scan ativo* `[intrusivo]`), Ferramentas (*Comparar com DHCP*, *Exportar CSV*, *Atualizar fabricantes*), Segurança (*Riscos da rede*, *Aparelhos autorizados*, *Roteador*, *Rede de visitantes*, *Guia do técnico*), Consumo (*Consumo API*) e card inferior de *Monitoramento* em tempo real (ou *Modo leitura* quando um site sem agente ativo está selecionado). Itens aparecem conforme o papel do usuário **naquela rede**.
- **Barra Superior:** Seletor de Site (só as redes do usuário), *Varrer agora*, toggle *Repetir a cada 10 min*, busca instantânea, filtro *Todos / Online / Offline*, Sino de eventos, Ajustes (abas *Parâmetros*, *Fonte e tamanho* e *Análise com Claude*), Novidades (o que mudou em cada versão, textos em `web/src/whatsNew.ts`), Sobre, Relatar problema, botão `PT / EN` com troca instantânea sem recarregar e Sair/Logout.
- **Estado do Agente:** Indicador visível *Agente online / offline desde HH:MM / sincronizando N varreduras*. Com agente offline, a lista mostra aparelhos em cinza (*Desconhecido*) em vez de *Ausente*.
- **Cartões de Resumo:** 4 KPIs com sparklines das últimas 12 varreduras (*Aparelhos online*, *Tipos de aparelho*, *Portas abertas*, *Tempo médio de resposta*).
- **Lista Agrupada & Log de Sessão:** Agrupamento colapsável (*Rede*, *Celulares e tablets*, *Computadores*, *TV e casa conectada*, *Não identificados*, *Ausentes e só no roteador*), chips verdes (TCP) e azuis (`/udp`), badges (`GATEWAY`, `AGENTE`, `AUSENTE`, `SÓ NO ROTEADOR`), avisos empilhados e log inferior.
- **Impressão A4:** Visualização dedicada do relatório de 1 página A4 com `@media print` para gerar PDF limpo via navegador.
- **Implementação (Marco 1, `web/` + `server/internal/{api,authz,control}`):** só o básico, com as regras de lista do v0.8.5 (`DeviceCardList`, `MainWindow`, `SummaryCard`, `SidebarView`, `TopBarView`), extraídas em `/mnt/project-files/xojo-v085/ui-layout-lista.md`:
  - **Login e primeiro acesso:** `POST /api/auth/login` abre sessão (cookie `asm_session`, `HttpOnly`, `SameSite=Strict`, `Secure`, já que a interface só responde em HTTPS; encerrada pelo *Tempo de inatividade* de Ajustes > Parâmetros, padrão 30 min, de 5 min a 12 h; 7 dias no máximo). A tela conta o uso real (mouse, teclado, toque, rolagem, somado entre abas via `localStorage`), avisa um minuto antes (*Continuar conectado*) e chama o logout no fim; enquanto há uso sem chamadas ao servidor, avisa o servidor a cada minuto. O ping do WebSocket de UI confere a sessão sem renová-la (`authz.Check`), então uma aba esquecida não segura a sessão. Parâmetros: `GET/PUT /api/params` (leitura para todos; mudança só pelo `owner`, porque valem para o servidor inteiro; auditoria `params.update`), gravados em `settings` (`params.idle_minutes`, `params.scan_interval_minutes`). Bloqueio progressivo depois de 5 falhas (1 min, dobrando até 15 min). O primeiro administrador nasce **só pela linha de comando** (`scripts/primeiro-acesso.sh` → `asm-server admin create`), como `owner` com papel `admin` em todas as redes; a UI apenas orienta quando não há usuário. Os demais usuários o dono cria na tela **Usuários e acesso** (seção Administração da barra lateral, só para o `owner`): nome, senha inicial e papel por rede; a conta nasce com `must_change_password` e, até a pessoa trocar a senha, a API só atende `/api/me`, `POST /api/me/password`, preferências e logout (`403 password_change_required`). O dono também troca papéis, desativa (derruba as sessões na hora) e redefine senha; outro `owner` só muda pela linha de comando. Requisições que mudam estado exigem JSON e mesma origem (`Origin`/`Sec-Fetch-Site`), além do `SameSite`.
  - **RBAC:** toda rota de `/api/` exige sessão; as de rede conferem o papel do usuário **naquela rede** (`network.view` para qualquer papel, `scan.run` para `admin` e `technician`). Rede sem papel responde 404, papel sem a ação responde 403. `/api/agents` só lista agentes das redes do usuário. `owner` não vê dados de rede sem papel nela.
  - **Auditoria:** `auth.login`, `auth.login_failed` (com o motivo), `auth.logout`, `user.created`, `role.granted`, `role.revoked`, `user.disabled`, `user.enabled`, `user.password_reset`, `user.password_changed` e `scan.requested` vão para `AUDIT_LOG`, que agora também recusa `DELETE` por trigger.
  - **Tela:** barra lateral com todas as seções do original (só *Aparelhos* e *Histórico* ativos; os demais itens aparecem apagados até o marco deles) e card de *Monitoramento* do agente; barra superior com rede, *Varrer agora*, filtro *Todos / Online / Offline* com contadores que respeitam a busca, busca por todas as palavras (nome, tipo PT e EN, IP, MAC, fabricante, cômodo, responsável, hostname), `PT / EN` instantâneo e *Sair*; 4 cartões com variação e sparkline das últimas 12 rodadas (`scans` ganhou `type_count` e `open_ports`, regravados quando a sondagem termina); lista nos 6 grupos do original, ordenada por IP com ausentes no fim, *Ausentes* recolhido, chips TCP verdes e UDP azuis (`/udp`, `+N`), selos `GATEWAY`, `AGENTE` (o "VOCÊ" do original), `AUSENTE` e `DESCONHECIDO` (agente offline), e RTT com 3 barrinhas. Textos pela chave PT com o dicionário de 1.557 pares do `Lang.xojo_code`.
  - **Favorito:** a estrela de cada linha marca e desmarca (`PUT /api/devices/{id}` com `favorite`, `scan.run`, auditado como `device.edit`), sem selecionar a linha e sem mudar a ordem. A marca é do aparelho, igual para todos os usuários da rede, e vai no arquivo de *Exportar rede*.
  - **Histórico:** clique seleciona; duplo clique (ou Enter) abre o *Histórico* do aparelho, 24 h ou 7 dias, com o flapping agrupado pelo pacote `timeline`. No original o duplo clique abria a edição, que fica para o marco de edição de aparelhos.
  - **Varrer agora:** `POST /api/networks/{id}/scan` manda `RUN_SCAN` a cada agente conectado da rede, sem lista de sub-redes: o agente escolhe as sub-redes das próprias interfaces que a política local permite (maiores que /22 viram a /24 do host, como no original). Quando o resultado chega, o servidor manda `PROBE_PORTS` para os aparelhos online sem sondagem nas últimas 24 h.
  - **Autorização da varredura:** rede nova em que o agente está abre sozinha, uma vez, a pergunta *Você tem autorização para varrer esta rede?*; *Responder depois* deixa uma faixa no topo. O técnico ou admin (`scan.authorize`) diz quem autorizou (a rede é minha, por escrito, só de boca), onde está o documento, se os dados podem ir à Anthropic e marca a declaração. `GET` e `PUT /api/networks/{id}/scan-auth`. *Autorizar varredura*, na barra lateral, mostra os registros e permite retirar a autorização. *Varrer agora* sem autorização responde 409 `not_authorized`. **Que rede é esta?** (`inventory/scanplace.go`): quando o local do agente já alimenta algum roteador e o que ele vê é desconhecido (`ask_place`), a mesma janela pergunta de que rede ele é e o `PUT` exige `place`: `{new_name}` cria uma rede separada (dono como admin; quem respondeu, com o papel que tem na rede do agente) e `{network_id, replaces?}` usa uma existente, com um roteador a mais ou no lugar de um trocado. Trocar, ou escolher rede que não é a do agente, exige admin nela. O roteador é criado na resposta, antes de qualquer aparelho, e `ROUTER_SOURCES` deixa o agente alimentá-lo. `known_in` sugere as redes que o usuário administra e que já têm o mesmo MAC (importada, por exemplo); o ASM nunca junta sozinho, porque a chave pode se repetir. Chave de sub-rede (sem MAC) não gera sugestão. `elsewhere` avisa, na rede aberta, que o agente dela está em outra. Roteador autorizado sem registro (rede excluída depois) volta como rede separada.
  - **Sondar portas:** janela que explica a sondagem (94 TCP + 10 UDP, sem senha, sem mudar nada; porta aberta não é problema por si só) e deixa escolher entre *todos os aparelhos online* e *só o selecionado* (opção B escolhida pelo André; a v0.8.5 sondava todos num clique, sem janela). `POST /api/networks/{id}/probe` com `{"device_id"?}` pede `scan.run`, ignora a idade da última sondagem e manda `PROBE_PORTS` a cada agente conectado que cobre os alvos; responde 409 `no_agent`, `no_targets` (sem varredura ou aparelho offline) ou `probe_running` (uma sondagem por agente por vez, liberada pelo resultado ou após 15 min), e audita `probe.requested`. O andamento vem dos eventos `probe_started` (com o total de aparelhos), `probe_progress` e `probe_finished`.
  - **Tempo real:** `GET /api/ws` (mesma sessão, mesma origem) avisa `scan_started`, `scan_finished`, `probe_started`, `probe_finished` e `agent_status` só das redes do usuário; a UI recarrega pela API, que aplica o RBAC de novo. A sessão é conferida a cada 30 s e a conexão cai no logout.
  - **Riscos da rede (Marco 3, PR 3):** cartões *ALTOS / MÉDIOS / BAIXOS / INTERNET*, lista por gravidade com título, aparelho e fonte, e o resumo fixo do `RiskChecks.Explain` (*O que é / Risco real / O que fazer / Evidência*) ao clicar. Títulos e evidências são montados na tela a partir de `detail_json`, com os textos do original e o dicionário PT/EN. *Verificar agora* (`POST /api/networks/{id}/risks/check`, `scan.run`) manda `RISK_CHECK` a cada agente conectado; na 1ª vez o admin vê a pergunta *"Consultar a exposição da sua casa na internet?"* e a resposta vai para `PUT /api/networks/{id}/risks/internet-consent`. A caixa *Consultar a exposição na internet* no pé muda depois. IP público mascarado (189.•.•.12). Eventos `risk_check_started`, `risk_check_finished` e `internet_check_finished` no WebSocket. Ainda não: eventos "achado"/"achado resolvido" no histórico do aparelho e a janela de detalhe separada (duplo clique do original).
  - **Roteador (Marco 3, PR 4):** as seis caixas da `RouterWindow` da v0.8.5, com as mesmas regras de cor: *Portas abertas pelo UPnP*, *UPnP*, *Gerência remota* (portas de gerência que o Shodan viu no IP público, por Riscos da rede, com aviso de CGNAT pelo IP da WAN), *DNS*, *Firmware* (cruzamento com CVE/KEV, revisão 2.38) e *Painel* (achado `http_admin` no gateway). Clique na caixa abre o detalhe (linhas, *O que é* ou *Risco real* e *O que fazer*); na caixa DNS, *Marcar como esperado* (`POST /api/networks/{id}/router/expected-dns`, `scan.run`, auditado como `router.dns_expected`) grava em `routers.expected_dns` e já resolve o achado `dns_unknown`. *Confirmar à mão no painel* (WPS desligado, Wi-Fi em WPA2/WPA3) vai para `PUT .../router/manual` (`router.manual_check`), guardado em `SETTINGS` por roteador. *Verificar agora* manda `ROUTER_CHECK` (com `public_ip` quando a rede consentiu a consulta à internet) e *Abrir painel do roteador* abre `http://<gateway>/`. Botão **?** com faixa de ajuda em palavras simples (cores e o que fazer por caixa, `web/src/routerHelp.ts`), no mesmo padrão do painel de eventos, aberta ou fechada por usuário (`ui.router_help`). Vários roteadores na rede viram abas.
  - **Firmware × CVE/KEV (revisão 2.38, `server/internal/fwvuln`):** o técnico digita a versão do firmware (e, se o UPnP não diz, o fabricante e o modelo) em `PUT /api/networks/{id}/router/firmware` (`scan.run`, auditoria `router.firmware_set`, `SETTINGS router_fw.<roteador>`). *Procurar falhas conhecidas* chama `GET .../router/vulns/preview`, que diz exatamente o que vai sair, e só depois do *Consultar* o `POST .../router/vulns` (auditoria `router.vulns_lookup`) roda em segundo plano: (1) API de produtos do NVD (`/cpes/2.0?keywordSearch=<modelo>`) e fica com o CPE que é exatamente o modelo (com ou sem `_firmware`), preferindo o mesmo fabricante; (2) `/cves/2.0?virtualMatchString=<cpe>` para cada produto (até 3), lendo as `configurations`; (3) compara a versão digitada com as faixas `versionStart/End*` só nos CPE de firmware (`o`; a versão do hardware é a revisão da placa); (4) catálogo KEV (1 download por dia, mesma tabela `NVD_CACHE`, chave `kev:catalog`, cópia velha de até 7 dias se o download falhar) completa a data do KEV e o uso em ransomware e acrescenta falhas do KEV que citam o modelo e o NVD ainda não ligou ao produto. Mesma fila de 6,5 s e cache de 7 dias do *Analisar aparelho* (cliente `ai.NVD` dividido). Estados: `affected_kev` (vermelho), `affected`, `model_kev`, `unknown_kev` (laranja), `model_cves`, `unknown`, `none`, `not_in_nvd`, `error`, `no_model` (cinza) e `clean` (verde, "não é garantia"). Resultado em `SETTINGS router_vulns.<roteador>` (até 60 CVEs) e achados no gateway: `router_kev` (alto; confiança `certain` quando a versão cai na faixa, `medium` quando só o modelo tem a falha) e `router_cve` (médio, versão na faixa). Busca que falhou não mexe nos achados. O Guia conta os dois na etapa do roteador. Limites ditos na tela: revisão de hardware não é conferida, falhas recentes podem não ter faixa no NVD, roteador de operadora quase nunca está no NVD. **Selo KEV** também no *Analisar aparelho* (`cisaExploitAdd` do NVD ou o catálogo guardado) e no achado `inet_vulns` do Shodan (CVEs do KEV vão para a frente e o achado sobe para alto), sempre só com o catálogo já guardado, sem download extra.
  - **Prioridades (revisão 2.69, `server/internal/priority`):** fila única de pares aparelho + CVE, ordenada por regra fixa, **sem IA**. As CVEs vêm da última análise concluída de cada aparelho (*Analisar aparelho*: "sim" = confirmada, "provável" = a conferir) e da busca do firmware do roteador. A regra é a árvore SSVC **CISA Coordinator 2.0.3** (as 36 linhas são conferidas em teste com a tabela publicada, `testdata/`): exploração conhecida × automatizável × impacto técnico × importância. Classes: `act` (*Corrigir agora*), `attend` (*Corrigir em breve*), `track_star` (*Acompanhar de perto*), `track` (*Manutenção normal*).
    - **Piso para falha já usada em ataques** (adaptação nossa, decisão do André de 2027-01-01): exploração ativa (KEV ou SSVC da CISA) fica no mínimo em `attend`, mesmo quando a tabela daria `track`. Muda 3 das 36 linhas, todas com automatizável = não: impacto parcial com importância baixa ou média, e impacto total com importância baixa. O item leva `cisa_class` com a classe da tabela, e a tela diz que ele subiu.
    - **Importância** (adaptação nossa, no lugar de "missão e bem-estar"): a **pior** das duas respostas de criticidade (parar e vazar). Resposta que falta conta como média, o item é marcado (`importance_assumed`) e diz para qual classe iria se fosse alta (`class_if_high`).
    - **Exploração:** KEV = ativa; senão, avaliação SSVC da CISA no registro da CVE; sem nenhuma das duas, "não há registro". **Automatizável e impacto:** CISA; senão, derivados do vetor CVSS; sem dado, o pior caso. A tela mostra a origem de cada resposta.
    - **Desempate** na mesma classe: porta aberta para a internet, EPSS, CVSS, código da CVE e aparelho.
    - **Rotas:** `GET /api/networks/{id}/priorities` calcula na hora com o que está guardado (`CVE_FACTS`), sem rede; `POST .../priorities/refresh` (`scan.run`, auditoria `priority.refresh`) busca em segundo plano, depois da janela de confirmação. Fontes: registros CVE (`raw.githubusercontent.com/CVEProject/cvelistV5`), EPSS diário (`epss.empiricalsecurity.com`) e KEV. Falha numa fonte não apaga o que estava guardado. `rule_version` muda com a regra.
    - **Limites ditos na tela:** aparelho não analisado não entra; achado sem CVE (Telnet, SMBv1) fica em *Riscos da rede*. As CVEs que o Shodan aponta no IP público também não entram. O item sai da fila quando uma nova análise ou a nova versão do firmware deixa de apontar a falha.
    - **Na lista de aparelhos,** a etiqueta *Corrigir agora* ou *Corrigir em breve* mostra a pior classe do aparelho, antes de *Impacto alto*; as duas classes de baixo não ganham etiqueta.
  - **Indicadores (Marco 3, PR 5):** a `IndicatorsWindow` da v0.8.5 ("resposta primeiro"). O servidor guarda uma foto por rede e dia (`KPI_SNAPSHOTS`), gravada depois de sondagem, riscos, roteador e consulta à internet, e ao abrir o painel com agente conectado (sem agente o painel só lê). A foto traz *pontos de risco* (alto 3, médio 2, baixo 1, achados abertos naquele instante), *altos abertos*, *serviços de risco* (`telnet`, `ftp`, `adb`, `smb1`, `snmp_public`, `upnp_igd`, `upnp_map`), *resolvidos* e *novos* desde a foto anterior (*novos de checagem nova* = regras que a rede nunca tinha tido, descontados quando a versão do app mudou), *cobertura* (presentes com portas sondadas sobre presentes, sem o próprio agente) e a versão do servidor. `GET /api/networks/{id}/indicators` junta as fotos diárias **por semana** (segunda a domingo, no fuso `TZ`) e devolve as 8 últimas semanas com foto: pontos, altos, serviços e cobertura vêm da última foto da semana; resolvidos, novos e novos de checagem nova somam os dias (cada foto conta desde a anterior, então a soma é "desde o fim da semana anterior"); a semana que tem a primeira foto da rede fica sem resolvidos/novos; a barra roxa marca semana em que a versão mudou; a semana atual vem como `current` ("em andamento"). O banco continua com uma foto por dia, sem migration; cores, veredito (melhorou, igual, piorou ou "subiu com as checagens novas da versão X") e "O que fazer para ficar tudo verde" são montados na web (`web/src/indicators.ts`), com a ajuda "?" em `web/src/indicatorHelp.ts` (`ui.indicators_help`). O "dia" segue o fuso do servidor (`TZ`, padrão `America/Sao_Paulo` no compose; a base de fusos vai embutida no binário). A "visita" da v0.8.5 (dia em que o técnico abriu o app) virou a semana: com o agente sempre ligado, comparar dia a dia quase sempre dava "igual" (decisão do André, 2026-12-20).
  - **Comparar com DHCP (Marco 4, PR 1):** a `DHCPWindow` da v0.8.5. O técnico escolhe o `.txt` com a lista de aparelhos conectados copiada do painel do roteador, ou cola a tabela direto. O servidor (`server/internal/inventory/dhcp.go`) lê de cada linha o MAC (`aa:bb:…`, `aa-bb-…`, também com octetos de 1 dígito como no `arp` do macOS, `aabb.cc…` ou 12 hex) e o 1º IPv4 de host; linha sem MAC só conta com IP privado (RFC 1918), como no `NetUtil` da v0.8.5. Cruza pelo MAC, incluindo os MACs já vistos do aparelho e dos registros juntados; sem MAC, cruza pelo IP, preferindo o aparelho online naquele IP ao registro antigo que já o usou (listas do Deco vêm com MAC "Não visível"; a tela avisa quantas linhas vieram sem MAC). Cada linha vira *vistos nos dois*, *no roteador, ausente no app* ou *só no DHCP*, e quem o app vê online sem estar na lista vira *só o app viu*. A cobertura é vistos/total, com meta de 95% (`vistos×100 ≥ total×95`, como no original). A última comparação fica em `settings` (`dhcp_last.<rede>`) e é o critério 1 do Guia do técnico. Rotas `GET /api/networks/{id}/dhcp` e `POST …/dhcp/compare` (ação `scan.run`, `dhcp.compare` no `AUDIT_LOG`, até 512 KB). Sem migration. Diferença: a lista principal não ganha a marca "SÓ NO DHCP".
  - **Guia do técnico (Marco 4, PR 3):** a `GuideWindow` da v0.8.5. No topo, a etapa atual, a barra "N de 6 etapas concluídas" e o botão **?** com a faixa de ajuda (`web/src/guideTexts.ts`, `ui.guide_help`). À esquerda, as 6 etapas (✓ ok, – pulada, número pendente); à direita, as instruções da etapa com um botão para cada tela (Varrer agora, Comparar com DHCP, Histórico no 1º aparelho sem nome, Riscos, Autorizados, Roteador, Visitantes) e a caixa *Agora nesta rede* com o que o app vê. Na etapa 6 (*Rede OK*), os 10 critérios em cartões (ok, pendente ou confirmar) com o botão que corrige cada um; *Senhas de fábrica* abre a confirmação à mão. *Pular…*/*Retomar* e *Concluir verificação* pedem `guide.run`; concluir pede técnico (padrão: usuário logado), cliente/local (lembrado por rede) e, com pendência, o motivo. Ao abrir: verificação com menos de 30 dias abre no *Rede OK* com a faixa verde; vencida recomeça do passo 1 com a faixa laranja; sem verificação, volta à última etapa aberta (`ui.guide_step`). A barra lateral mostra o selo `ok/10` da última conclusão: verde só com 10/10, laranja se ficou pendência, e laranja "vencida" depois de 30 dias; a faixa "Última verificação completa" segue a mesma regra e diz quantas pendências ficaram. Com a etapa travada, uma linha acima do rodapé diz o que falta para liberar o *Próximo* (as linhas laranja/vermelhas do quadro) e como seguir; o **?** ao lado do *Próximo* explica quando ele libera, pular com motivo e ir por outra etapa pela lista. "Sondar portas" do original vira *Varrer agora* (a sondagem roda depois da varredura).
  - **Relatório A4 do Guia (Marco 4, PR 4):** o `GuideReport` da v0.8.5. O servidor (`server/internal/inventory/report.go` + `report.html.tmpl`, `html/template`) monta uma página A4 autocontida, sem script nem recurso externo, em PT ou EN. Ela traz o cabeçalho (rede, técnico, cliente/local, data da conclusão, data da impressão e versão), o anel ok/total com o veredito, os 10 critérios em cartões, a borda da rede (desenho Internet–Roteador–Rede da casa, UPnP, DNS, WPS/WPA, novos desde a aprovação, rede de visitantes), a linha das 6 etapas com as puladas e as assinaturas *Técnico responsável* e *Ciente do cliente*. **Imprime a foto gravada na conclusão** (`GUIDE_RUNS.snapshot_json`), não o estado do momento (decisão do André, 2026-12-19; a v0.8.5 recalculava ao exportar). Rota `GET /api/networks/{id}/guide/runs/{run|latest}/report?lang=pt|en[&download=1]` (ação `network.view`), com CSP própria (`default-src 'none'`, só estilo embutido) e `frame-ancestors 'self'` para a pré-visualização. Na tela do Guia, *Exportar relatório…* abre a pré-visualização com a escolha da verificação e do idioma, *Imprimir ou salvar PDF* (diálogo do navegador) e *Baixar .html*. O e2e confere que o relatório cabe em 1 página A4 nos dois idiomas.
  - **Exportar CSV:** o `MainWindow.ExportCSV` e o `HistoryWindow.ExportCSV` da v0.8.5. O item da barra lateral abre uma janela que explica o arquivo e baixa **todos os aparelhos da rede** (ignora busca e filtro, como o original), com as mesmas 15 colunas e ordem da lista do original, mais quatro colunas da criticidade no fim. No Histórico, *Exportar CSV…* baixa os eventos do período (data e hora, evento, detalhe). O arquivo é montado no navegador (`web/src/csv.ts`), que já tem a lista e as traduções; `GET /devices` passou a trazer `netbios`, `sources` e `services`. Divergências aprovadas pelo André (2026-12-19): UTF-8 com BOM e CRLF; formato *Excel em português* (`;`, padrão) ou *padrão* (`,`), lembrado na preferência `ui.csv_format`; célula que começa com `= + - @` ganha `'` na frente (nomes vêm da rede); data com ano no fuso do navegador; estado traduzido; coluna DHCP vem da última comparação salva. O motivo da classificação (*por quê*) não é gravado no banco e fica de fora. Cada exportação é registrada por `POST /api/networks/{id}/export` (ação `network.view`, auditoria `csv.export` com tipo, formato e quantidade).
  - **Exportar e importar rede** (`inventory/transfer.go`): leva um local inteiro de uma instalação para outra sem conexão entre elas. Em *Redes*, **Mais > Exportar…** (`POST /api/sites/{id}/export`, admin do local, auditoria `network.exported`) baixa um `.asmrede`: gzip de JSON com uma linha por registro, cabeçalho com versão do formato e do schema e linha final com a contagem, que acusa arquivo cortado. **Importar…** (`POST /api/sites/import?name=&duplicate=1&router=`, só o `owner`, até 100 MB, auditoria `network.imported`) cria **sempre um local novo**, numa transação, com todos os ids trocados (toda instalação tem a mesma `net_default`). A rede que já está no servidor devolve `already_imported` até a pessoa confirmar (`SETTINGS` `import_origin.<rede>`). Aparelhos que estavam online entram como `unknown`; os agentes da origem entram como removidos, só para o histórico; um agente pareado depois no local reconhece o roteador pela `router_key` e continua o histórico. **Não vão:** usuários e papéis, segredos, convites, auditoria, Consumo da API, evidência bruta (`RESULTS`) e a autorização de consulta à internet. O arquivo de um schema mais novo é recusado (`newer_file`). Toda tabela ou coluna nova precisa entrar em `xferTables` ou `xferSkipped`: o `TestTransferCoversSchema` falha se for esquecida. O arquivo não é cifrado, e a janela avisa. Antes de gravar, `POST /api/sites/import/preview` lista as faixas do arquivo e quantos aparelhos cada uma tem; `router` (repetido, com os ids do arquivo) escolhe as que entram. As outras são gravadas e removidas na mesma transação, para as referências serem conferidas inteiras.
  - **Remover uma faixa** (`inventory/routerdelete.go`): `POST /api/sites/{id}/routers/{rid}/delete` (só o `owner`, auditoria `router.deleted`) tira um roteador com os aparelhos, o histórico e os achados dele. Por dentro, o roteador passa para uma rede temporária, apagada pelo mesmo `siteDeletes` de *Excluir rede*, tudo numa transação. Recusa (`router_in_use`) o roteador visto na última varredura de um agente, que voltaria na seguinte; `GET /api/sites/{id}/routers` traz `in_use` para a tela. Ficam os `NETWORK_EVENTS`, os indicadores e os relatórios já gravados, que são da rede inteira.
  - **Excluir rede** (`inventory/sitedelete.go`): `POST /api/sites/{id}/delete` com `{"name"}` igual ao da rede (só o `owner`, auditoria `network.deleted` com o nome e as contagens) apaga o local e tudo o que é dele, numa transação. Recusa a `net_default` (`main_site`: é onde entra o agente sem convite), rede com agente pareado (`has_agents`) e a última rede ativa do usuário (`last_site`); `GET /api/sites` traz `delete_block` para a tela explicar antes. **Ficam:** `AUDIT_LOG`, o valor em `API_USAGE` (sem o aparelho), a linha em `DELETED_NETWORKS` (nome para a Auditoria) e `REVOKED_AGENTS` (o certificado de agente removido continua recusado). Registro juntado (`merged_into`) acompanha o aparelho que o mostra, mesmo entre redes. Roteador que um agente de outro local ainda enxerga reaparece no local do agente, e a janela avisa. Tabela nova com dado de rede precisa entrar em `siteDeletes`: o `TestDeleteSiteLeavesNothing` procura os ids em todas as colunas.
  - **Atualizar fabricantes:** o `LoadOUIManual` da v0.8.5 só abria um arquivo. Aqui (pedido do André, 2026-12-19) o **servidor baixa a base**, mas só quando o dono do servidor clica *Baixar agora*, depois de a janela explicar para que serve a lista e **mostrar de onde vai baixar**: os três CSVs oficiais da IEEE (`standards-oui.ieee.org/oui/oui.csv`, `/oui28/mam.csv`, `/oui36/oui36.csv`) e, só se a IEEE falhar, a base já validada que o workflow semanal publica no repositório (`raw.githubusercontent.com/.../main/proto/oui/data/oui.tsv.gz`). *Importar arquivo…* continua para rede sem internet (CSVs ou oui.txt da IEEE, ieee-oui.txt do arp-scan); arquivo com as três faixas substitui a base, arquivo parcial é somado à atual. Toda base inteira passa pelas regras do workflow (mínimo de 40 mil prefixos, três faixas, queda máxima de 2%); se falhar, nada muda. A base fica em `<dados>/oui/` (`oui.tsv.gz` + `info.json`) e sobrevive a reinícios; se uma imagem nova trouxer embutida uma base mais nova, vale a embutida. Ao trocar, o servidor recalcula na hora o fabricante de todos os aparelhos (só onde a base conhece o prefixo; MAC privado e fabricante do UPnP ficam como estão). Pacote `server/internal/vendors`; rotas `GET /api/vendors` e `POST /api/vendors/download|import` (só o dono do servidor, porque a base vale para todas as redes; auditoria `oui.update`). O contêiner do servidor precisa de saída HTTPS para esses dois hosts (respeita `HTTPS_PROXY`). **Atualização automática a cada 15 dias** (pedido do André, 2026-12-19): interruptor na mesma janela, ligado por padrão; deixá-lo ligado é a permissão para o servidor baixar sozinho das fontes que a janela mostra. O servidor confere de hora em hora; a próxima é 15 dias depois da data da base em uso e, depois de uma falha, no mínimo 1 dia depois dela. Estado em `<dados>/oui/auto.json`; rota `PUT /api/vendors/auto` (mesma permissão, auditoria `oui.auto`). A janela mostra a próxima data e o resultado da última automática; falha vira `oui.update_failed` na auditoria, aviso no log e selo laranja *falhou* no item da barra lateral.
  - **Rede de visitantes (Marco 3, PR 6):** a `GuestTestWindow` da v0.8.5 em três cartões: *1. Redes* (rede principal, nome da rede de visitantes como aparece no Wi-Fi e *Não tem rede de visitantes?* com motivo, que fica registrado para o Guia do técnico), *2. Interface de visitantes do agente* (*Verificar interface* manda `ISOLATION_TEST` com `detect_only`; cada erro e cada estado vem com o que fazer em palavras simples) e *3. Último teste* (isolada, vaza ou inconclusivo, com *O que é*, *Risco real*, *O que fazer* e a matriz aparelho × portas × resultado). Botão **?** com a faixa de ajuda (`web/src/guestHelp.ts`, `ui.guest_help`).
  - **Ainda não:** edição de aparelho, *Repetir a cada 10 min* (depende do scheduler do agente), sino de eventos, log inferior, tema escuro, gestão de usuários e papéis pela UI.

---

## 4. Fluxos Críticos em Tempo Real

### 4.1 Pareamento de Agente, Política e Ciclo de Scan Autônomo

```mermaid
sequenceDiagram
    participant Agente as asm-agent (LAN)
    participant Buffer as Buffer local (agente)
    participant Server as asm-server (WSS Hub)
    participant UI as Web UI (Navegador)

    Agente->>Server: Conecta WSS (mTLS, cert do agente) + HELLO {proto: v1, agent_version}
    Server-->>Agente: ACK {proto negociado} + POLICY assinada (escopos, intervalo 10m, janela 24h)
    Agente->>Agente: Valida assinatura e interseção com política local

    loop A cada 10 min (scheduler LOCAL, com ou sem conexão)
        Agente->>Agente: Coleta ARP + mDNS + SSDP + NetBIOS + Gateway MAC por escopo
        Agente->>Buffer: Grava SCAN_RESULT {scan_id, observed_at, gateway_mac, subnet, devices[]}
        alt Conectado
            Buffer->>Server: Envia SCAN_RESULT
            Server-->>Buffer: ACK scan_id (remove do buffer)
        else Desconectado
            Buffer->>Buffer: Retém (até 7 dias / 200 MB)
        end
    end

    Server->>Server: Processa por observed_at, idempotente por scan_id
    alt Gateway MAC desconhecido e "Perguntar sempre" ativo
        Server-->>UI: WS Event: UNKNOWN_ROUTER_PROMPT
        UI->>Server: POST /api/routers/assign (rede, apelido ou substituir)
    end
    Server->>Server: Atualiza inventário, eventos, alertas e ausências (2 scans executados)
    Server-->>UI: WS Push: SCAN_COMPLETED + novos eventos/alertas

    opt Novo aparelho, IP mudou ou >24h
        Agente->>Agente: PROBE_PORTS local (94 TCP + 10 UDP)
        Agente->>Server: PROBE_RESULT (via buffer)
        Server-->>UI: WS Push: PORTS_UPDATED
    end

    opt Clique "Varrer agora"
        UI->>Server: POST /api/sites/{id}/scan
        Server->>Agente: CMD assinado: RUN_SCAN {nonce, exp}
    end
```

### 4.2 Agente Offline vs. Aparelho Ausente

```mermaid
stateDiagram-v2
    [*] --> Online
    Online --> Ausente: 2 varreduras EXECUTADAS sem resposta
    Ausente --> Online: Respondeu (evento "Voltou à rede")
    Online --> Desconhecido: Agente sem heartbeat > 90 s
    Ausente --> Desconhecido: Agente sem heartbeat > 90 s
    Desconhecido --> Online: Agente reconecta e buffer mostra aparelho presente
    Desconhecido --> Ausente: Buffer sincronizado mostra 2 varreduras sem resposta
    note right of Desconhecido
        Nenhum evento "Saiu da rede" é gerado.
        A UI mostra um único alerta "Agente offline".
    end note
```

### 4.3 Análise de Vulnerabilidade e Scan Ativo com Claude

```mermaid
sequenceDiagram
    participant UI as Web UI
    participant Server as asm-server
    participant NVD as NVD (nvd.nist.gov)
    participant Claude as Anthropic API
    participant Agente as asm-agent (LAN)

    UI->>Server: POST /api/devices/{id}/analysis
    Server->>NVD: Busca CVEs (vendor + model)
    UI->>Server: GET /api/ai/analyses/{sid} (a cada 1 s)
    Server-->>UI: Texto editável dos 3 níveis + custo estimado + identificadores para o alerta de dado privado
    UI->>Server: POST /api/ai/analyses/{sid}/send (texto revisado, nível Rápida/Padrão/Profunda)
    Server->>Claude: Envia apenas texto revisado + prompt fixo
    Claude-->>Server: Avaliação de CVEs + resumo + tokens usados
    Server->>Server: Grava histórico do aparelho, log de custo API e AUDIT_LOG
    Server-->>UI: Exibe tabela de CVEs e ações

    Note over UI,Agente: Fluxo Scan Ativo (intrusivo, até 15 verificações e 12 rodadas, ação active_scan.run)
    UI->>Server: GET /api/devices/{id}/active-scan (agente, kill-switch, chave)
    UI->>Server: POST /api/devices/{id}/active-scan {lang, authorized: true}
    Server->>Server: AUDIT_LOG: active_scan.start (com a declaração)
    loop Até 15 verificações, 12 rodadas ou Parar
        Server->>Claude: Histórico + 4 ferramentas (tcp_connect, banner_grab, http_get, finish_report)
        Claude-->>Server: tool_use (porta/caminho validados no servidor)
        Server->>Agente: CMD assinado: EXEC_ACTIVE_CHECK {target_ip, check, port, path}
        alt Kill-switch local desligado
            Agente-->>Server: CMD_ACK rejected (kill_switch)
            Server->>Server: Encerra o scan e explica como ligar no policy.yaml
        else Permitido
            Agente-->>Server: RESULT kind=active_check (limpo: só ASCII, sem IP/MAC)
            Server->>Claude: tool_result marcado como não confiável
        end
        Server-->>UI: WS active_scan {device_id} (a janela relê o estado)
    end
    Server->>Server: Grava vuln_analyses (texto 90 dias), device_history, api_usage, AUDIT_LOG active_scan.done
    Server-->>UI: Relatório: Gravidade, Achado, Risco real, O que fazer
```

---

## 5. Modelo de Dados Conceitual

O banco principal utiliza **SQLite em modo WAL** (com backup automático `.bak` antes de migrations), estruturado via interface `Repository` em Go para suportar **PostgreSQL** futuramente sem reescrever regras de negócio.

Mudanças desta revisão no modelo:
- **Agente ↔ Roteador passa a ser N:N** via `AGENT_SCOPES`: um agente cobre várias VLANs/roteadores, e um roteador pode ter agente substituto.
- **`DEVICES` vira o aparelho lógico**; os MACs ficam em `DEVICE_MACS` (vários por aparelho, com histórico). Resolve MAC aleatório sem perder o histórico.
- **`PORT_STATES`** entra explicitamente no ER.
- **`ROLE_BINDINGS`** e **`AUDIT_LOG`** implementam RBAC por rede e auditoria.
- **`GUEST_TOKENS`** guarda tokens efêmeros de visitantes.

```mermaid
erDiagram
    USERS ||--o{ ROLE_BINDINGS : has
    NETWORKS ||--o{ ROLE_BINDINGS : scopes
    USERS ||--o{ AUDIT_LOG : acts
    NETWORKS ||--o{ AUDIT_LOG : concerns
    USERS ||--o{ TECHNICIAN_CHECKS : performs
    NETWORKS ||--o{ ROUTERS : contains
    NETWORKS ||--o{ AGENTS : owns
    AGENTS ||--o{ AGENT_SCOPES : covers
    ROUTERS ||--o{ AGENT_SCOPES : covered_by
    ROUTERS ||--o{ DEVICES : hosts
    DEVICES ||--|{ DEVICE_MACS : identified_by
    DEVICES ||--o{ DEVICE_HISTORY : logs
    DEVICES ||--o{ PORT_STATES : exposes
    NETWORKS ||--o{ FINDINGS : tracks
    NETWORKS ||--o{ DAILY_VISITS : snapshots
    NETWORKS ||--o{ APPROVALS : authorizes
    NETWORKS ||--o{ TECHNICIAN_CHECKS : audits
    NETWORKS ||--o{ GUEST_TOKENS : issues
    DEVICES ||--o{ AI_ANALYSES : evaluated_by
    AI_ANALYSES ||--o{ API_USAGE_LOGS : bills

    USERS {
        string id PK
        string username
        string password_hash
        bool is_owner
        bool disabled
        datetime last_login_at
    }
    ROLE_BINDINGS {
        string user_id FK
        string network_id FK
        string role
        datetime granted_at
        string granted_by FK
    }
    AUDIT_LOG {
        int id PK
        datetime created_at
        string actor_user_id FK
        string actor_agent_id FK
        string network_id FK
        string action
        string target_type
        string target_id
        string source_ip
        string detail_json
    }
    NETWORKS {
        string id PK
        string name
        string contact
        string address
        string notes
        bool shodan_opt_in
        bool archived
        int retention_days
    }
    ROUTERS {
        string id PK
        string network_id FK
        string nickname
        string gateway_mac
        string subnet_cidr
        string expected_dns
        bool auto_scan_enabled
        int scan_interval_sec
        datetime last_scan_at
    }
    AGENTS {
        string id PK
        string network_id FK
        string name
        string cert_fingerprint
        string status
        string version
        int proto_version
        datetime last_seen_at
        datetime offline_since
    }
    AGENT_SCOPES {
        string agent_id FK
        string router_id FK
        string interface
        string subnet_cidr
        int vlan_id
    }
    DEVICES {
        string id PK
        string router_id FK
        string current_ip
        string detected_name
        string custom_name
        string detected_type
        string custom_type
        string vendor
        string room
        string owner
        string purchase_ym
        string notes
        string criticality
        string impact
        string leak
        string leak_data
        bool is_favorite
        bool is_gateway
        string presence_state
        int missed_scans
        int last_latency_ms
        string auth_status
    }
    DEVICE_MACS {
        string mac PK
        string device_id FK
        bool is_private_mac
        string link_reason
        datetime first_seen_at
        datetime last_seen_at
    }
    PORT_STATES {
        string device_id FK
        int port
        string proto
        string state
        int consecutive_misses
        string banner
        datetime first_open_at
        datetime last_checked_at
    }
    DEVICE_HISTORY {
        int id PK
        string device_id FK
        datetime created_at
        datetime observed_at
        string source
        string severity_dot
        string event_type
        string detail
        string lang
    }
    FINDINGS {
        string id PK
        string network_id FK
        string device_id FK
        string rule_key
        string severity
        string confidence
        string source
        string status
        string title
        string evidence
        datetime first_seen_at
        datetime resolved_at
    }
    DAILY_VISITS {
        string id PK
        string network_id FK
        date visit_date
        string app_version
        int risk_points
        int open_high
        int risky_services
        int resolved_count
        int new_count
        float coverage_pct
    }
    GUEST_TOKENS {
        string id PK
        string network_id FK
        string token_hash
        datetime expires_at
        datetime used_at
        string created_by FK
    }
```

**Notas do modelo**
- `DEVICES.presence_state` ∈ `online | absent | unknown`. `unknown` é usado quando o agente do escopo está offline ([§4.2](#42-agente-offline-vs-aparelho-ausente)).
- `DEVICE_MACS.link_reason` registra por que um MAC foi associado ao aparelho (`manual_merge`, `mdns_hostname`, `upnp_uuid`, `first_seen`). A mesclagem automática é só sugestão; a confirmação continua manual (*Aparelhos autorizados → mesclar MAC aleatório*).
- **Schema implementado no Marco 1** (`server/internal/store/migrations/0001_inventario.*.sql`): `NETWORKS` (com a rede padrão do standalone), `ROUTERS` (chave = MAC do gateway, ou `subnet:<cidr>` sem gateway), `AGENTS`, `AGENT_SCOPES`, `DEVICES`, `DEVICE_MACS`, `PORT_STATES` (`open | closed | miss1`), `DEVICE_HISTORY` (campos estruturados `origin/kind/field/old_value/new_value/ref`, como o `asset_events` do original, no lugar de `detail/lang`), `NETWORK_EVENTS` (eventos sem aparelho: `agent_offline`, `agent_online`, `router_new`), `AUDIT_LOG`, `RESULTS` (dedupe + evidência bruta), `SCANS`, `PROBE_RUNS` e `SETTINGS`. Versão em `PRAGMA user_version`; `asm-server migrate status|up|down [versão]` sobe e desce, sempre com backup `asm.db.v<versão>.bak` (via `VACUUM INTO`) antes. O servidor sobe as migrations pendentes ao iniciar. A migration `0002_auth_rbac` cria `USERS` (com `failed_logins`/`locked_until` do bloqueio progressivo), `ROLE_BINDINGS`, `SESSIONS` (só o hash do token) e acrescenta `type_count`/`open_ports` em `SCANS`. O resto entra em migrations próprias nos PRs que o usam.
- `DEVICES.presence_state` ganhou `new` (paridade com o estado *novo* da v0.8.5).
- **Migration `0003_autorizados` (Marco 3):** `BASELINES` (aprovação da lista por rede), `DEVICE_APPROVALS` (`authorized | pending | unrecognized | removed`, com `flagged_at`), `MERGE_REJECTS` e `FINDINGS`. Em `FINDINGS` o texto é montado na exibição: no lugar de `title`/`evidence` fica `detail_json` com os fatos, e a chave única é (`network_id`, `device_id`, `rule_key`, `target`), para o achado reabrir em vez de duplicar. Por ora só a regra `not_approved` grava achados; as regras da Central de riscos entram na mesma tabela.
- **Migration `0007_roteador` (Marco 3):** `ROUTER_CHECKS`, a última verificação de cada roteador (`ROUTER_RESULT` como chegou, `checked_at` do agente; resultado mais antigo que o gravado é ignorado). Os DNS esperados ficam em `ROUTERS.expected_dns`.
- **Migration `0008_indicadores` (Marco 3):** `KPI_SNAPSHOTS`, uma foto dos indicadores por rede e dia (`kpi_snapshots` da v0.8.5). `-1` = sem dado (primeira visita, nenhum aparelho presente).
- **Migration `0009_visitantes` (Marco 3):** `ISOLATION_TESTS`, um registro por teste completo da rede de visitantes (`isolated`, `leaks` ou `inconclusive`, contagens e a matriz em `details_json`). O estado da última detecção da interface, o teste pendente e o "não se aplica" ficam em `SETTINGS` por rede.
- **Migration `0010_guia` (Marco 4):** `GUIDE_RUNS`, uma linha por verificação concluída do Guia do técnico (`done_at`, usuário, `technician`, `client`, `ok_count`/`total`, `exceptions`, `reason` e `snapshot_json` com a foto que o relatório imprime).
- **Migration `0012_analises` (Marco 5, PR 2):** `VULN_ANALYSES` (uma linha por envio ao Claude: rede, aparelho, usuário, nível, modelo pedido e o que respondeu, `ok` ou `failed`, CVEs candidatas, resultado, resumo, contagens, texto enviado, `sent_hash` SHA-256, tamanho, aviso de dado privado, custo e `text_purged_at`) e `NVD_CACHE` (resposta bruta por busca, 7 dias). O nível escolhido fica em `SETTINGS` (`ai.level`); o *down* apaga as duas tabelas e o ajuste.
- **Migration `0011_ia` (Marco 5):** `API_USAGE`, uma linha por chamada ao Claude (`at`, `kind` = `analise` ou `scan`, rede, aparelho, nome mostrado, modelo que respondeu, usuário, tokens de entrada e saída, `cost_usd`). A chave cifrada e o interruptor ficam em `SETTINGS` (`ai.key`, `ai.enabled`); o *down* apaga os dois.
- **Migration `0017_roteador_por_local`:** `ROUTERS.router_key` passa a ser única por local (`network_id`, `router_key`), não no servidor. Um agente só escreve em roteador do próprio local ou em um que um admin moveu dele para outro local; essas origens ficam em `ROUTER_SOURCES` (`router_id`, `network_id`), gravadas por *Mover para outra rede* e, para os já movidos, a partir dos eventos `router_moved_in`. Escopos que ligavam um agente ao roteador de outro local sem mudança feita por admin são apagados; aparelhos já misturados ficam onde estão. Mover para um local que já tem a mesma chave é recusado (`router_exists`).
- **Migration `0018_varias_placas`:** `DEVICE_CARDS` (as outras placas de um aparelho juntado: MAC, IP, presença e IP da última sondagem) e `MAC_OVERLAPS` (IP de uma placa também respondido por outra, com o número de varreduras), que alimenta a sugestão de juntar.
- **Migration `0019_excluir_rede`:** `DELETED_NETWORKS` e `REVOKED_AGENTS`; os triggers que proíbem `DELETE` em `DEVICE_HISTORY` e `NETWORK_EVENTS` passam a deixar sair só linhas de uma rede registrada em `DELETED_NETWORKS`.
- **Migration `0020_criticidade`:** `DEVICES.criticality` (`high | medium | low`; `NULL` = ainda não informada, diferente de baixa) e `DEVICES.impact` (o que para na empresa); `DEVICES.leak` (mesmos níveis) e `DEVICES.leak_data` (que dados vazariam). São duas perguntas independentes: o app não calcula um nível único. Vão no arquivo de *Exportar rede*. Ao juntar dois registros, o antigo manda; se falta a resposta a uma pergunta, o nível e o texto dela vêm do novo. A criticidade não entra em *Riscos da rede* nem no texto enviado ao Claude.
- **Migration `0021_autorizacao_varredura`:** `SCAN_AUTHORIZATIONS` (`network_id` do local do agente + `router_key`), com `pending`, `authorized`, `denied` ou `legacy` (já era varrida antes da migration: continua, sem registro de quem autorizou), quem autorizou, como, referência do documento, `ai_allowed` e quem registrou. Não entra na exportação da rede.
- **Migration `0022_prioridades`:** `CVE_FACTS`, uma linha por CVE com o que as fontes públicas dizem dela (avaliação SSVC da CISA, CVSS e quem deu a nota, KEV, EPSS) e a data de cada consulta. Vale para o servidor inteiro, não diz em que rede ou aparelho a CVE está, não expira e não entra na exportação da rede.
- `ROLE_BINDINGS` tem chave composta (`user_id`, `network_id`). Papéis: `admin` (gerencia a rede, aprova aparelhos, Scan Ativo), `technician` (Guia, checks, Scan Ativo se habilitado pelo admin da rede), `viewer` (leitura).

---

## 6. Segurança, Privacidade e Empacotamento Docker

### 6.1 Isolamento e Privilégios dos Containers
- **`asm-server`**: Roda com usuário não-root (`UID 10001`), sem privilégios especiais de rede (`network_mode: bridge`). A interface web só responde em HTTPS (9443 no container, 443 no host); a porta HTTP (8080 no container, 80 no host) só redireciona. O certificado é autoassinado, gerado na primeira subida e guardado em `asm-server-data/web-tls/` (SAN = loopback + `ASM_TLS_SANS`, 397 dias, refeito a 30 dias do vencimento ou quando entra um nome novo), ou o do cliente, montado em `/etc/asm-server/tls/{cert,key}.pem`. Sem HSTS, de propósito: com certificado autoassinado e acesso por nome, o HSTS tiraria o botão de aceitar o aviso. Um proxy reverso TLS na frente continua possível.
- **`asm-agent`**: Roda em host Linux com `network_mode: host`, `cap_drop: [ALL]` e **`cap_add: [NET_RAW]`** apenas. Sistema de arquivos raiz `read_only: true`, `/tmp` em `tmpfs`, `no-new-privileges: true` e volume dedicado só para o buffer e a política local.
  - O processo roda como **UID 0 dentro do container, sem nenhuma capability além de `NET_RAW`**. Um usuário não-root só teria `NET_RAW` efetiva via capability de arquivo, e `no-new-privileges` bloqueia exatamente esse ganho. Root sem capabilities extras, com raiz somente leitura, é o arranjo menos privilegiado que ainda permite raw sockets.
  - `NET_RAW` cobre ARP sweep (`AF_PACKET`) e ICMP raw. Ler `/proc/net/arp`/netlink, entrar em grupos multicast (mDNS/SSDP/WS-Discovery) e fazer bind em interface (`SO_BINDTODEVICE`, kernel ≥ 5.7) não exigem capability extra. Escutar portas abaixo de 1024 (como a 137 do NetBIOS) exigiria `NET_BIND_SERVICE`; por isso a descoberta consulta sempre a partir de portas efêmeras e nunca escuta portas fixas.
  - `NET_ADMIN` **foi removido**. Só seria necessário para o agente criar/alterar interfaces ou VLANs, o que fica a cargo do administrador do host. Se algum caso futuro exigir, ele entra num perfil opcional documentado, nunca no padrão.

### 6.2 Defesa do Agente contra Servidor Comprometido
O servidor central é o componente mais exposto (internet, várias redes, contas de usuários). Se ele ou uma conta `admin` for comprometido, o agente **não pode** virar uma porta de entrada irrestrita nas redes dos clientes. Defesa em camadas:

```mermaid
flowchart LR
    S["asm-server"] -->|"CMD + assinatura Ed25519<br/>nonce + exp"| T["Transporte WSS<br/>mTLS / cert fixado"]
    T --> V{"Assinatura válida?<br/>nonce novo? não expirou?"}
    V -->|Não| R1["Rejeita + log local"]
    V -->|Sim| P{"Política local<br/>(arquivo no host do cliente)"}
    P -->|"Alvo fora da allowlist<br/>ou limite excedido"| R2["Rejeita + reporta"]
    P -->|"Scan Ativo desligado<br/>(kill-switch)"| R3["Rejeita + reporta"]
    P -->|Permitido| E["Executa com timeout<br/>e rate-limit locais"]
```

1. **Canal autenticado nos dois sentidos.** Agente e servidor usam mTLS (TLS 1.3) com CA própria do `asm-server`. O agente autentica o servidor pela CA interna (`ASM_SERVER_CA_FILE`, que substitui as CAs do sistema) e/ou pelo pin da chave pública (`ASM_SERVER_PIN`); sem um dos dois ele não sobe. Em implantações atrás de proxy que termina TLS, o agente fixa (pinning) a chave pública do servidor e o servidor valida o certificado do agente repassado pelo proxy. O token de pareamento é de uso único e só serve para emitir o certificado do agente: o agente gera a própria chave e envia só o CSR, e o `agent_id` vai no CN do certificado. O certificado vale 365 dias e o agente o renova sozinho no último terço (`POST /v1/renew`, autenticado pelo certificado atual, com a mesma chave), sem derrubar a sessão. Agente removido não renova. Como a renovação mantém a identidade viva, uma cópia roubada da chave só perde o acesso com *Remover* o agente, não pelo vencimento.
2. **Comandos assinados.** Toda ordem (`POLICY`, `PING`, `RUN_SCAN`, `PROBE_PORTS`, `ROUTER_CHECK`, `RISK_CHECK`, `ISOLATION_TEST`, `EXEC_ACTIVE_CHECK`, `UPDATE`) é assinada com uma chave Ed25519 de comando, separada da chave TLS. Cada comando carrega `nonce`, `exp` (no máximo 5 min após `ts`) e `to` (o `agent_id` de destino), todos cobertos pela assinatura, contra replay e contra reaproveitar um comando em outro agente. O campo `kid` permite rotacionar a chave com o agente confiando em mais de uma. Comandos emitidos antes de o processo do agente subir são recusados, para que um reinício (que zera o cache de nonces) não reabra a janela de replay. A chave de comando pode ficar fora do host do servidor (ex.: KMS ou HSM) em implantações MSP, de modo que roubar o banco ou o TLS não basta para comandar agentes. A especificação byte a byte está em [`proto/README.md`](../proto/README.md).
3. **Política local no agente (`/etc/asm-agent/policy.yaml`, somente leitura no container):**
   - `allowed_cidrs`: sub-redes que o agente pode tocar. Padrão: apenas as sub-redes diretamente conectadas às interfaces do escopo.
   - `denied_cidrs`: exceções (ex.: rede de OT, servidores críticos).
   - `max_targets_per_cmd`, `max_concurrent_conns`, `allowed_ports`: tetos que o servidor não pode ultrapassar.
   - `active_scan_enabled: false` (**kill-switch**): o cliente desliga o Scan Ativo do lado dele; o servidor só consegue ver o estado, nunca mudá-lo.
   - `internet_lookup_enabled: false`: se o agente pode consultar o IP público (`api.ipify.org`) quando o `ROUTER_CHECK` ou o `RISK_CHECK` pede. Só a política local liga.
   - `guest_interfaces: []`: interfaces do host ligadas à rede de visitantes, usadas só pelo `ISOLATION_TEST`. Ficam fora da varredura e do `allowed_cidrs` automático.
   - `allow_remote_update`: se o agente aceita auto-update ([§6.5](#65-versionamento-do-protocolo-e-atualização-do-agente)).
   - A política efetiva é a **interseção** da política do servidor com a local.
4. **Superfície mínima.** O agente não abre portas de escuta, não executa comandos arbitrários (só a lista fixa de checks) e registra localmente (log rotativo) toda ordem recebida e recusada, para o cliente auditar sem depender do servidor.

### 6.3 Autenticação Web, RBAC e Auditoria
- Senhas com no mínimo 12 caracteres (vale para senhas novas; as antigas continuam entrando) e Argon2id (64 MiB, t=2, p=1, no máximo 2 cálculos simultâneos); 2FA TOTP opcional (recomendado para `owner` e `admin`, ainda não implementado). Usuário inexistente custa o mesmo tempo que senha errada.
- Limites de login, contados **antes** de conferir a senha (tentativas simultâneas não escapam): 5 falhas do mesmo IP na mesma conta bloqueiam aquele par de 1 a 15 min; 30 falhas do mesmo IP em 15 min, somando todos os nomes, bloqueiam o IP até o fim da janela; 50 falhas seguidas numa conta, somando todos os IPs, bloqueiam a conta de 1 a 15 min. Os dois últimos não valem para um IP de onde aquele usuário entrou nos últimos 30 dias, para um ataque não trancar o dono fora do servidor. IPv6 conta por `/64`. Nome inexistente segue os mesmos limites por IP. Os contadores por IP ficam em memória; o da conta, no banco. A auditoria grava uma linha por bloqueio. Com proxy na frente, os limites só enxergam o IP real com `ASM_TRUST_PROXY=1`, que usa o **último** IP do `X-Forwarded-For` (o que o proxy acrescentou).
- Autorização avaliada no servidor por (`usuário`, `rede`, `ação`). Não existe papel global além de `owner`.
- Ações intrusivas (Scan Ativo, envio à Anthropic, aprovação de aparelho, consentimento para mandar o IP público ao Shodan InternetDB, mudança de política, emissão de token de agente/visitante) sempre geram entrada no `AUDIT_LOG`. O consentimento é a ação `internet.consent`, só do `admin` da rede (`risk.internet_consent` na auditoria); verificar riscos é `scan.run` (`risk.check_requested`). O Guia do técnico usa a ação `guide.run` (admin e técnico): `guide.skip`, `guide.resume`, `guide.passwords` e `guide.conclude` vão para a auditoria; `dhcp.compare` registra cada Comparar com DHCP. O log é *append-only* (triggers recusam `UPDATE` e `DELETE`) e aparece na tela **Auditoria** (seção Administração): o dono do servidor vê todos os locais e as linhas sem local (entrar, sair, usuários); o `admin` de um local vê só as linhas dos locais que administra; técnico e só consulta não veem a tela. `GET /api/audit` filtra por local, ação (código exato ou grupo terminado em `.`), usuário e período, em páginas de 100 (`before_id`); `GET /api/audit.csv` exporta com os mesmos filtros (UTF-8 com BOM, `;`, até 20 000 linhas, célula que começa com `= + - @` ganha `'` contra fórmula) e grava `audit.export`.
- IA Claude: ligar ou desligar a análise e guardar ou apagar a chave são só do `owner` (`ai.settings`, `ai.key_set`, `ai.key_delete` na auditoria). *Analisar aparelho* é a ação `ai.analyze` (admin e técnico na rede): cada envio à Anthropic, com sucesso ou falha, gera `ai.analyze` com nível, modelos, hash e tamanho do texto, CVEs, aviso de dado privado, custo e resultado. A sessão de análise só é vista por quem a abriu (ou pelo `owner`); o papel é conferido de novo no envio.
- **Autorização da varredura** (`scan.authorize`, admin e técnico na rede): nenhuma rede nova é varrida antes de alguém declarar quem autorizou. A resposta é gravada na mesma transação que a auditoria (`scan.authorized` ou `scan.denied`, com forma, nome, referência e envio à IA). Se o envio à Anthropic não foi autorizado, *Analisar aparelho* e *Scan ativo* respondem `ai_not_authorized` antes de qualquer dado sair. **Limite:** agente anterior a esta função não conhece a trava e ainda varre uma vez ao ligar; o servidor descarta o resultado sem guardar nada e pausa a varredura automática dele. Só atualizar o agente impede a varredura. Sem o MAC do gateway, a chave é a faixa, que pode se repetir em outro lugar; a tela avisa.
- *Scan ativo* é a ação `active_scan.run` (admin e técnico na rede). `active_scan.start` grava a declaração de autorização marcada na janela, o IP e o agente; `active_scan.stop` registra quem parou; `active_scan.done` registra o resultado (`ok`, `stopped`, `stopped_by_user`), verificações, rodadas, custo e o id gravado em `vuln_analyses`. Um scan parado ou com falha também é gravado (status `failed`), porque algo já foi enviado à Anthropic.

### 6.4 Limitação do `ASM_MASTER_KEY`
`ASM_MASTER_KEY` fica no mesmo host que o banco. Isso protege **cópias do banco e backups** (um `.db` vazado sem a chave não revela a chave da Anthropic nem tokens), mas **não protege contra quem já controla o host ou o container** do `asm-server`, que consegue ler a variável de ambiente e o banco. Recomendações:
- Fornecer a chave via Docker secret ou arquivo montado (`ASM_MASTER_KEY_FILE`), não via env var em texto no compose.
- Guardar backups e chave em locais separados.
- Para MSP, avaliar KMS externo (Vault, AWS KMS, etc.) numa fase futura.

### 6.5 Versionamento do Protocolo e Atualização do Agente
**Protocolo WSS versionado.** Agentes e servidor vão conviver em versões diferentes.
- No `HELLO`, o agente informa `proto_min`/`proto_max` e o servidor escolhe a maior versão comum. Sem versão comum, o servidor responde `UPGRADE_REQUIRED` e o agente segue operando offline (buffer) até ser atualizado.
- Mensagens em JSON (ou Protobuf numa versão futura) com envelope `{type, proto, id, ts, exp, nonce, to, kid, sig, payload}` (os cinco do meio só em comandos). Campos novos são opcionais; remoção só em versão maior. Especificação e vetores de teste em [`proto/`](../proto/README.md).
- O servidor suporta **pelo menos N-1** versões maiores do protocolo.

**Auto-update do agente.**
- O servidor anuncia `UPDATE {version, image_digest, sig}` assinado. O agente só aceita se `allow_remote_update: true` na política local e se o digest bater com a assinatura do canal de release.
- Implementação recomendada: o agente **não** atualiza a si mesmo dentro do container (isso exigiria acesso ao socket Docker, o que equivale a root no host). Em vez disso, a imagem é publicada com tags por canal (`stable`, `beta`) e a atualização fica a cargo de um mecanismo do host (Watchtower restrito ao container do agente, `systemd` timer com `docker compose pull`, ou atualização manual). O agente apenas reporta sua versão e se está desatualizado.
- A UI mostra a versão de cada agente e alerta quando está abaixo do mínimo suportado. **Implementado no Marco 2 (PR 6):** o mínimo é a versão do próprio servidor (agente e servidor saem da mesma tag; `git describe` compara X.Y.Z e a distância em commits), e protocolo abaixo de `proto.VersionMax` também conta. `GET /api/networks/{id}/agents` devolve `version_status` (`current | outdated | unknown`, este para builds `dev`) e `server_version`; a tela mostra uma faixa *Agente desatualizado* e, em *Agentes deste local*, o selo e o comando de atualização (`git pull && docker compose … up -d --build`). O aviso fica na faixa e não no sino, que é só de eventos de aparelho.

### 6.6 Retenção e Purga de Dados
O histórico *append-only* cresce sem limite. Política padrão (configurável por rede em `NETWORKS.retention_days` e globalmente):

| Dado | Retenção padrão | Observação |
| :--- | :--- | :--- |
| `DEVICE_HISTORY` | Indefinido | Nunca apagado, como na v0.8.5 (trigger bloqueia `DELETE`), a não ser que o dono exclua a rede inteira (§3.3). A proposta de 365 dias com resumo mensal foi descartada pelo André em 2026-12-21 (limpeza conservadora) |
| Resultados brutos de scan | 90 dias | Só os estados derivados são mantidos depois. 90 dias por paridade com a v0.8.5 (decisão do André, 2026-12-17). Purga diária implementada no Marco 1 |
| `DAILY_VISITS` | Indefinido | Pequeno; base dos Indicadores |
| `AUDIT_LOG` | 2 anos | Não editável pela UI. Purga diária implementada no Marco 2: a migration `0016` troca o trigger que bloqueava todo `DELETE` por um que só deixa sair linha com mais de 730 dias; o job apaga em lotes com 1 dia de folga e grava `retention.purge` com as contagens |
| `API_USAGE_LOGS` | 2 anos | Base do *Consumo API*. Purga diária implementada no Marco 2, junto com a auditoria |
| Texto enviado à Anthropic (`VULN_ANALYSES.sent_text`) | 90 dias | Depois o texto é apagado e ficam o hash SHA-256, o tamanho e o resultado (decisão do André, 2026-12-19). Purga diária |
| `NVD_CACHE` | 7 dias | Respostas do NVD reaproveitadas entre análises e buscas de firmware; catálogo KEV (`kev:catalog`, baixado de novo após 1 dia) |
| Buffer local do agente | 7 dias / 200 MB | Apagado após ACK do servidor |
| Aparelhos não vistos | Indefinido | A proposta de arquivar após 180 dias ficou fora (decisão do André, 2026-12-21); continuam como *Ausente* |

A purga roda em job diário, em lotes, seguida de `VACUUM` incremental no SQLite. *Append-only* passa a significar "não editável pela aplicação", com expiração por política.

### 6.7 Modos de `docker-compose` Previstos
1. **Standalone (LAN única / Homelab) — Marco 1:**
   - Sobe `asm-server` + `asm-agent` (`network_mode: host`) no mesmo `docker-compose.yml`, comunicando localmente pelo mesmo protocolo WSS (em `localhost`, com mTLS gerado automaticamente na primeira execução).
   - Na primeira execução o servidor cria a CA interna e a chave de comando (volume `asm-server-data`) e publica no volume `asm-bootstrap` o que o agente local precisa: `ca.crt`, `command.pub`, `server.pin` e um `pairing.token` de uso único. O agente monta esse volume somente leitura, pareia e guarda o próprio certificado no volume `asm-agent-data`.
   - O listener de agentes (`8443`) escuta só em loopback por padrão. A política local vem de `deploy/agent/policy.yaml`, montado somente leitura em `/etc/asm-agent/policy.yaml`.
2. **Central + Agentes Remotos (Multi-cliente) — Marco 2:**
   - Servidor central com `docker-compose.server.yml`: listener de agentes aberto (`8443`), `ASM_TLS_SANS` obrigatório e `ASM_AGENT_PUBLIC_URL` opcional. A interface web pode ficar atrás de Caddy/Traefik; a porta de agentes não pode ter TLS terminado no proxy (mTLS + pin), só passagem TCP.
   - Pontas remotas com `docker-compose.agent.yml` e um `.env.agent` gerado pela tela *Agentes deste local*: `ASM_SERVER_URL=wss://...`, `ASM_SERVER_PIN` (pin SPKI do servidor) e `ASM_PAIRING_TOKEN` (uso único, prazo de 1 h a 7 dias, já ligado a uma rede). Não há CA nem chave de comando para copiar: o pareamento, autenticado pelo pin, devolve o certificado do agente e a chave pública de comando, que o agente guarda em `identity/command.pub` e nunca troca depois.
   - Tokens ficam no banco só como SHA-256 (`pairing_tokens`). *Remover* um agente grava `agents.revoked_at`: o servidor recusa o WebSocket dele (403) e derruba a sessão aberta.
3. **Teste Efêmero de Rede Visitantes — Marco 3:**
   - Execução pontual: `docker run --rm --network host ghcr.io/.../asm-agent guest-test --server wss://... --token <guest_token>`. Token de uso único, TTL padrão 15 min, só permite enviar o resultado do teste daquela rede.

---

## 7. Estrutura de Diretórios

```text
ASM-Discovery-Docker/
├── docker-compose.yml              # Standalone (Server + Local Agent)
├── docker-compose.server.yml       # Servidor Central + Reverse Proxy (opcional)
├── docker-compose.agent.yml        # Agente Remoto leve para clientes Linux
├── CONTRIBUTING.md                 # Fluxo de PR e Definition of Done
├── Makefile                        # Atalhos locais (test, lint, build, smoke)
├── .github/
│   ├── workflows/ci.yml            # CI que aplica a Definition of Done (job agregador "DoD")
│   └── pull_request_template.md
├── scripts/
│   └── compose-smoke.sh            # compose up + /healthz 200 em até 60 s
├── docs/
│   └── ARCHITECTURE.md             # Documentação viva da arquitetura
├── proto/                          # Módulo Go do contrato agente↔servidor (envelope, assinatura, vetores em testdata/)
├── deploy/
│   └── agent/policy.yaml           # Política local do agente (montada somente leitura)
├── server/                         # Módulo Go: asm-server
│   ├── cmd/server/main.go
│   ├── internal/
│   │   ├── api/                    # Rotas REST, Auth, WebSocket de UI
│   │   ├── agents/                 # Hub WSS de agentes: pareamento, sessão, comandos assinados
│   │   ├── authz/                  # Login, sessões, RBAC por rede e Audit Log
│   │   ├── control/                # "Varrer agora", sondagem após varredura e avisos da UI (WebSocket)
│   │   ├── devseed/                # Rede de demonstração para dev e E2E (fora da imagem)
│   │   ├── domain/                 # Entidades, Regras de Risco, Guia, Indicadores
│   │   ├── inventory/              # Ingestão idempotente (dedupe no banco, ACK pós-commit), inventário e motor de eventos
│   │   ├── classify/               # Classificação de tipo (NetUtil.Classify da v0.8.5)
│   │   ├── timeline/               # Linha do tempo com flapping agrupado na exibição
│   │   ├── policy/                 # Política por site + assinatura de comandos
│   │   ├── priority/               # Fila de prioridades: regra SSVC, dados públicos das CVEs, sem IA
│   │   ├── ai/                     # Cliente NVD, Anthropic e Orquestrador Active Scan
│   │   ├── report/                 # Gerador de Relatório A4 HTML/@media print
│   │   ├── retention/              # Jobs de purga e agregação
│   │   ├── store/                  # SQLite (WAL + migrations up/down com backup .bak)
│   │   ├── crypto/                 # AES-256-GCM, Argon2id, CA interna, Ed25519
│   │   └── webui/                  # embed.FS da SPA (dist/ copiado de web/ no build da imagem)
│   └── Dockerfile
├── agent/                          # Módulo Go: asm-agent
│   ├── cmd/agent/main.go
│   ├── internal/
│   │   ├── scheduler/              # Agendador local (10m / 24h) a partir da política
│   │   ├── buffer/                 # Buffer local SQLite com reenvio após ACK
│   │   ├── identity/               # Chave e certificado mTLS do agente, pareamento
│   │   ├── guard/                  # Política local, allowlist, kill-switch, verificação de assinatura
│   │   ├── discovery/              # ARP, mDNS, SSDP, NetBIOS, OUI, Gateway MAC
│   │   ├── prober/                 # Scanner TCP (94) e UDP (10) com rate-limit; catálogo em catalog.yaml
│   │   ├── checks/                 # Risk checks, Router UPnP/DNS, Shodan/ipify
│   │   ├── commands/               # Execução dos comandos aprovados (RUN_SCAN, PROBE_PORTS, ROUTER_CHECK, RISK_CHECK, ISOLATION_TEST, EXEC_ACTIVE_CHECK)
│   │   ├── active/                 # Executor de lista fixa do Scan Ativo
│   │   ├── guest/                  # Teste de isolamento (2ª interface / efêmero)
│   │   └── transport/              # Cliente WSS outbound, mTLS, negociação de protocolo
│   └── Dockerfile
└── web/                            # SPA React + TypeScript + Tailwind CSS
    ├── src/
    │   ├── i18n/                   # Dicionários PT-BR e EN com troca instantânea
    │   ├── components/             # Sidebar, TopBar, SummaryCards, DeviceList, Modais
    │   ├── pages/                  # Devices, Indicators, Risks, AuthDevices, Router, Guest, Guide, APIUsage, Audit
    │   └── print/                  # Template do Relatório A4
    └── package.json
```

---

## 8. Roadmap por Marcos e Checklist de Paridade

A paridade com a v0.8.5 deixa de ser meta do primeiro marco. O Marco 1 é uma **fatia vertical** que atravessa todas as camadas (agente → protocolo → servidor → banco → UI) em modo standalone, valida as decisões mais arriscadas (acesso L2 em Docker, rate-limit, protocolo, autonomia do agente) e já é útil sozinha.

```mermaid
flowchart LR
    M1["Marco 1<br/>Fatia vertical standalone"] --> M2["Marco 2<br/>Multi-site e multi-agente"]
    M2 --> M3["Marco 3<br/>Segurança, Roteador e Visitantes"]
    M3 --> M4["Marco 4<br/>Guia do Técnico e Relatório A4"]
    M4 --> M5["Marco 5<br/>IA Claude e Scan Ativo"]
```

> O schema, o protocolo versionado, a assinatura de comandos e a política local entram **já no Marco 1**, mesmo rodando num host só. Adiá-los obrigaria a mudar o contrato quando os agentes remotos chegarem.

### Marco 1 — Fatia vertical standalone
> **Fechado em 2026-12-18 (decisão do André).** Validado numa VM Linux em *bridge*: a varredura achou 25 aparelhos, o mesmo número da v0.8.5 na mesma LAN; a diferença de 1 celular com MAC privado numa rodada isolada veio da tabela ARP da VM enchendo aos poucos, não de fonte de descoberta quebrada. Os itens ainda não entregues passam para os próximos marcos (lista abaixo).

- [x] **Descoberta & Inventário:** ARP, mDNS, SSDP, NetBIOS, WS-Discovery, lookup OUI (atualizável via `oui.txt`/`oui.csv`), agrupamento por categoria, aparelho lógico com vários MACs. *(O banco já protege os campos do usuário.)*
- [x] **Sondagem de Portas:** Lista exata das 94 portas TCP e 10 serviços UDP (Apêndice A), limite de ~6 conexões por aparelho, regra de 2 falhas consecutivas para UDP.
- [x] **Eventos & Alertas:** Ausência após 2 scans executados, estado *Desconhecido* com agente offline, histórico *append-only*, detecção de flapping e MAC trocado. *(Avisos empilhados e sino 24h/7 dias ainda não.)*
- [x] **Agente autônomo:** scheduler local, buffer offline, reenvio idempotente, heartbeat.
- [x] **Base de segurança:** protocolo v1 com negociação, mTLS local automático, comandos assinados, política local com allowlist e kill-switch, `NET_RAW` apenas.
- [x] **UI básica:** Aparelhos, Histórico, cartões de resumo, log da sessão, seletor PT/EN, login com RBAC por rede. *(Sondar portas ganhou janela própria na revisão 2.31.)*
- [ ] **Ferramentas mínimas:** Exportar CSV.

**Pendências levadas adiante:** tela Sondar portas, Exportar CSV, avisos empilhados e sino, edição de aparelho pela UI.

### Marco 2 — Multi-site e multi-agente
- [x] Central + agentes remotos (`docker-compose.server.yml` / `.agent.yml`), pareamento por token de uso único, pinning do servidor (PR 1 do Marco 2: tela *Agentes deste local*, convite, remover agente).
- [x] Agente cobrindo várias VLANs/roteadores (`AGENT_SCOPES`). *PR 4:* o agente varre as interfaces e VLANs 802.1Q do host (cada sub-rede vira um roteador, com `vlan_id` em `AGENT_SCOPES`); `ASM_AGENT_SCOPES=eth0,eth0.20=10.0.20.0/23` escolhe interfaces e troca a sub-rede padrão, sempre dentro da política local; os roteadores da primeira rodada de um local entram sem o aviso *Roteador novo*.
- [x] **Multi-site:** ~~Seletor *Aqui agora* vs *Outros locais (modo leitura/remoto)*~~ (substituído pelo modelo central: todos os locais ao vivo, decisão do André 2026-12-20), modal de *Roteador novo* (com mesclagem de roteador substituído), *Gerenciar locais* (arquivamento, contato, endereço, notas). *Feito no PR 2:* seletor de locais com cor e estado do agente, e *Gerenciar locais* (criar, ficha, arquivar, apelido de roteador), rotas `/api/sites`. *Feito no PR 3:* aviso *Roteador novo neste local* (é um a mais, substituiu outro com mesclagem dos aparelhos pelo MAC, ou é de outro local) e *Mover…* roteador entre locais. Os dados seguem o roteador: o agente continua no local onde foi pareado e passa a atender também o local de destino (*Varrer agora*, *Sondar portas* e avisos ao vivo usam os agentes que enxergam os roteadores do local; risco e isolamento continuam no local do agente).
- [x] Multiusuário com RBAC por rede, `AUDIT_LOG` e tela de auditoria.
- [x] Versão dos agentes na UI e alerta de agente desatualizado; retenção e purga (conservadora: auditoria e consumo da API em 2 anos).

### Marco 3 — Segurança, Roteador e Visitantes
- [x] **Aparelhos autorizados:** aprovar a lista, não reconheço, retirar, mesclar MAC aleatório, "são diferentes" (PR 1 do Marco 3).
- [x] **Coleta do roteador no agente:** UPnP IGD (descrição, regras de porta), DNS + PTR, IP público opcional, achados `upnp_map` e `dns_unknown` (PR 2 do Marco 3, sem tela).
- [x] **Centro de Riscos:** 8 checagens no agente, achados `telnet`, `ftp`, `adb`, `smb1`, `http_admin`, `tls_old`, `cert_expired`, `snmp_public`, `upnp_igd` e `inet_port`/`inet_vulns`/`inet_tag` pelo Shodan InternetDB com consentimento, tela *Riscos da rede* (PR 3 do Marco 3).
- [x] **Roteador:** 6 caixas, marcar DNS como esperado, confirmação manual WPS/WPA, ajuda "?" (PR 4 do Marco 3).
- [x] **Firmware × CVE e KEV:** versão digitada pelo técnico, confirmação do que sai, faixas de versão do NVD, catálogo KEV da CISA, achados `router_kev`/`router_cve`, selo KEV no Analisar e no Shodan (revisão 2.38; era o "CVE e KEV" prometido no roadmap da v0.8.5).
- [x] **Indicadores:** 5 indicadores com meta, veredito, 8 últimas semanas, barra roxa de versão nova, "O que fazer" e ajuda "?" (PR 5 do Marco 3).
- [x] **Rede de Visitantes, 2ª interface:** teste de isolamento pela interface de visitantes do agente, achado `guest_leak` e tela com ajuda "?" (PR 6 do Marco 3).
- [ ] **Rede de Visitantes, agente efêmero:** token de uso único e TTL curto (PR 7 do Marco 3).
- [x] **Comparar com DHCP:** `.txt` ou tabela colada, meta 95% (PR 1 do Marco 4, pré-requisito do Guia).
- [x] **Ferramentas & Preferências:** Atualizar fabricantes, Fonte/Tamanho (`Aa`), Sobre/Novidades.

### Marco 4 — Guia do Técnico e Relatório
- [x] **Tela do Guia do técnico:** 6 etapas, 10 critérios com o botão que corrige cada um, pular/retomar com motivo, concluir com técnico/cliente, selo na barra lateral e ajuda "?" (PR 3 do Marco 4).
- [x] **Relatório A4 do Guia:** 1 página para assinatura em PT e EN, com a foto da conclusão; pré-visualizar, imprimir/salvar PDF e baixar (PR 4 do Marco 4). Com isso o Marco 4 está completo em código.

### Marco 5 — IA Claude
- [x] **IA Claude:** Chave segura (PR 1), *Consumo API* (PR 1), NVD e *Revisar o que é enviado* (PR 2: Rápida/Padrão/Profunda, edição livre, alerta de dados privados), *Scan ativo* (executor no agente, PR 3; servidor e tela, PR 4: até 15 verificações, avisos ao vivo, botão Parar, respeito ao kill-switch local) e etapa 5 do Guia com dados reais (PR 5). Falta a validação com chave real na rede: `docs/ai-lan-checklist.md`.

**Critério de saída de cada marco:** funcionalidades do marco testadas contra uma rede real de referência (homelab com IoT, VLAN de visitantes e ao menos um aparelho com MAC aleatório) e comparadas lado a lado com a v0.8.5.

---

## 9. Premissas a Validar

| Premissa | Tipo | Como validar | Impacto se falsa |
| :--- | :--- | :--- | :--- |
| Há demanda real de MSP com vários clientes | Suposição | Contar clientes multi-site interessados antes do Marco 2 | Se a maioria for LAN única, o Marco 2 pode ser adiado e o produto ficar como binário único com agente embutido |
| Todo cliente terá um host Linux com acesso L2 | Suposição | Levantar o parque dos primeiros clientes | Sem Linux, é preciso appliance (Raspberry Pi) ou agente nativo fora do Docker |
| `NET_RAW` basta para todas as funções do agente | Validada em parte (VM Linux amd64, 2026-12-18) | Falta Raspberry Pi OS (arm64) | Reintroduzir `NET_ADMIN` em perfil opcional |
| SQLite aguenta o volume de um servidor MSP | Suposição | Teste de carga com 50 agentes simulados | Antecipar o PostgreSQL |

---

## 10. Registro de Decisões (ADR) e Changelog

### ADR-001 — Go em vez de Rust
**Status:** Aceita.

**Contexto.** O trabalho pesado é I/O de rede concorrente (sondar 94 portas em muitos aparelhos, manter WebSockets, rodar agendadores) e parsing de protocolos de descoberta. O agente roda com `NET_RAW` na rede do cliente e processa dados que não controlamos.

**Decisão.** Go para `asm-server` e `asm-agent`.

**Motivos.**
- Goroutines resolvem a concorrência de rede de forma simples.
- Bibliotecas maduras: `gopacket` (ARP/raw sockets), `zeroconf` (mDNS), `nhooyr.io/websocket` (WSS), `modernc.org/sqlite` (sem CGO), `embed.FS` (SPA).
- Binário estático trivial para `amd64` e `arm64`; imagem final de 10 a 20 MB.
- Chega à paridade mais rápido, e escopo é o maior risco do projeto.
- Go também é memory-safe; a vantagem de Rust no parsing de pacotes hostis é pequena.

**Alternativa considerada.** Rust, pelo menos no agente, por memória/latência previsíveis e máxima robustez no parsing. Rejeitada por enquanto: o GC do Go é irrelevante para essa carga, inclusive em Raspberry Pi, e a diferença de tamanho de binário é de poucos MB.

**Reavaliar se:** for necessário rodar o agente em hardware muito limitado (roteador OpenWrt, abaixo de 64 MB de RAM), ou se a equipe for fluente em Rust e não em Go. Como o contrato agente↔servidor é um protocolo versionado ([§6.5](#65-versionamento-do-protocolo-e-atualização-do-agente)), reescrever só o agente continua possível sem tocar no servidor.

### ADR-002 — Agente autônomo com fronteira de confiança local
**Status:** Aceita.

**Contexto.** Na versão 1 do documento, o servidor agendava cada varredura e o agente apenas obedecia. Isso causava dois problemas: (a) perda de link parava o monitoramento e, após 2 ciclos, gerava falsos "ausentes"; (b) um servidor comprometido tinha controle total sobre todos os agentes, e portanto sobre todas as redes de clientes.

**Decisão.** O agente agenda localmente, mantém buffer e aplica política local que o servidor não pode ampliar. Comandos são assinados e o canal usa mTLS/pinning. O servidor distingue *agente offline* de *aparelho ausente*.

**Consequências.** Mais código no agente (scheduler, buffer, guard) e protocolo com idempotência. Em troca, a disponibilidade e o raio de impacto de um comprometimento do servidor ficam sob controle do cliente.

### ADR-003 — RBAC por rede
**Status:** Aceita.

**Contexto.** Papéis globais (`Admin`/`Técnico`/`Leitura`) permitiam que o técnico do cliente A visse o cliente B.

**Decisão.** Papéis atribuídos por rede (`ROLE_BINDINGS`), filtro aplicado na camada de repositório, `owner` como único papel global e `AUDIT_LOG` para ações sensíveis.

### ADR-004 — Paridade por marcos, começando por fatia vertical
**Status:** Aceita.

**Contexto.** "Paridade completa no primeiro marco" concentrava todo o risco numa entrega única e ancorava o escopo na v0.8.5.

**Decisão.** Marco 1 standalone com descoberta, portas, eventos e UI básica, já com o protocolo e a base de segurança definitivos. Multi-agente, segurança de borda, Guia e IA em marcos seguintes ([§8](#8-roadmap-por-marcos-e-checklist-de-paridade)).

**Argumento contrário registrado.** Se a maioria dos usuários for de LAN única, a topologia híbrida é complexidade paga cedo demais; um binário único com agente embutido entregaria antes. Mitigação: o Marco 1 já é standalone, e o Marco 2 só começa após validar a demanda de MSP ([§9](#9-premissas-a-validar)).

### Changelog

| Versão | Data | Mudanças |
| :--- | :--- | :--- |
| 1 | — | Documento inicial (paridade completa v0.8.5 no primeiro marco). |
| 2 | 2026-12-17 | **Segurança:** mTLS/pinning, comandos assinados Ed25519 com nonce/exp, política local no agente (allowlist, limites, kill-switch do Scan Ativo), novo diagrama de fronteira de confiança. **Agente autônomo:** scheduler local, buffer offline com reenvio idempotente, heartbeat, estado *Desconhecido* separado de *Ausente* (novo diagrama de estados). **RBAC:** papéis por rede (`ROLE_BINDINGS`), papel global `owner`, `AUDIT_LOG`. **Modelo de dados:** agente N:N roteador (`AGENT_SCOPES`), aparelho lógico + `DEVICE_MACS`, `PORT_STATES` no ER, `GUEST_TOKENS`, `presence_state`, `observed_at`, `retention_days`. **Containers:** removido `NET_ADMIN`; só `NET_RAW` + `no-new-privileges`. **Operação:** token de visitante de uso único com TTL de 15 min, limitação do `ASM_MASTER_KEY` documentada, versionamento do protocolo WSS (N-1), estratégia de atualização do agente, política de retenção e purga. **Escopo:** paridade substituída por 5 marcos, Marco 1 como fatia vertical standalone. **Novas seções:** Premissas a validar (§9) e ADRs (§10), incluindo Go vs Rust. |
| 2.1 | 2026-12-17 | Esqueleto do repositório (Marco 1, PR 1): §6.1 explica por que o agente roda como UID 0 só com `NET_RAW`; §7 inclui CI, `scripts/`, `CONTRIBUTING.md` e `server/internal/webui/`. |
| 2.2 | 2026-12-17 | Protocolo WSS v1 (Marco 1, PR 2): §6.2 detalha pareamento (CSR + token de uso único), campos `to`/`kid` assinados e recusa de comandos anteriores ao início do agente; §6.5 lista o envelope completo e aponta para `proto/README.md`; §6.7 descreve o bootstrap do modo standalone (volumes e porta 8443 em loopback); §3.2 detalha o buffer SQLite do agente (WAL, reenvio paginado, descartes persistidos); §7 inclui `proto/` como módulo Go, `deploy/agent/policy.yaml`, `server/internal/agents/` e `agent/internal/{identity,commands}/`. |
| 2.3 | 2026-12-17 | Descoberta no agente (Marco 1, PR 3): §3.2 descreve a implementação do Discovery Collector (ARP sweep `AF_PACKET`, consultas mDNS/SSDP/NetBIOS/WS-Discovery de porta efêmera, sem escuta passiva por enquanto, só IPv4) e a fonte da base OUI; §6.1 explica por que nenhuma porta fixa é escutada. Os parsers são próprios (sem `gopacket`/`zeroconf`, citados no ADR-001): só `golang.org/x/sys` virou dependência direta. |
| 2.4 | 2026-12-17 | Atualização semanal automática da base OUI por GitHub Actions (IEEE, com `oui-data` como alternativa), validada e proposta por PR (§3.2). |
| 2.5 | 2026-12-17 | Sondagem de portas no agente (Marco 1, PR 4): §3.2 descreve o Controlled Port Prober (comando `PROBE_PORTS`, `PROBE_PROGRESS` efêmero, `PROBE_RESULT`), o catálogo em arquivo de dados (lista oficial do Apêndice A da v0.8.5, PR #10), o despacho "porta por porta" com até `max_concurrent_conns` por aparelho, a regra das 2 falhas UDP como no original (só conta com o aparelho vivo na rodada, estado por aparelho em SQLite), teto global 32, UDP com reenvio e a aplicação de `allowed_ports` (o kill-switch do Scan Ativo não se aplica à sondagem). |
| 2.6 | 2026-12-17 | Paridade restante com a v0.8.5 (§3.2): payloads UDP do catálogo viram modelos montados na hora (SNMPv3 *discovery* + v2c, IP do alvo no SSDP, IP local no SIP, ids aleatórios); descoberta ganha mDNS direto, lista de tipos mDNS do original, XML de descrição UPnP e `rtt_ms`. |
| 2.7 | 2026-12-17 | Eventos e persistência no servidor (Marco 1, PR 5): §3.1 descreve a implementação do Event & Alert Engine com as regras do `Inventory.xojo_code` da v0.8.5 (presença por rodadas executadas, `FindAsset`, `RecordPortRun`, flapping agrupado na exibição) e a decisão nova de desempate da classificação; §5 lista o schema implementado, `presence_state = new` e o `asm-server migrate`; §6.6 registra que o histórico ainda não é purgado e passa os dados brutos de 30 para 90 dias, por paridade com a v0.8.5; §7 troca `ingest/` e `storage/` por `inventory/`, `classify/`, `timeline/` e `store/`. |
| 2.8 | 2026-12-17 | Interface web básica (Marco 1, PR 6): §3.1 troca o JWT por sessão no banco; §3.3 descreve login, primeiro acesso pela linha de comando, RBAC nas rotas, auditoria, tela, histórico, "Varrer agora" (RUN_SCAN sem alvos = sub-redes do agente, seguido de PROBE_PORTS) e o WebSocket de UI; §5 lista a migration `0002_auth_rbac`; §6.3 detalha os parâmetros do Argon2id e o bloqueio. |
| 2.9 | 2026-12-17 | Aparelhos autorizados (Marco 3, PR 1): §3.1 descreve aprovação da lista, sincronização depois da varredura, sugestão e execução de mesclagem e a ação `devices.approve` (só admin); §5 lista a migration `0003_autorizados` (`BASELINES`, `DEVICE_APPROVALS`, `MERGE_REJECTS`, `FINDINGS` com `detail_json`); §8 marca o item no Marco 3. |
| 2.10 | 2026-12-18 | Interruptor "Repetir a cada 10 min" (paridade com a v0.8.5): §3.2 descreve a pausa da varredura automática por rede, gravada no servidor e levada ao agente por `auto_scan_paused` na `POLICY`. |
| 2.11 | 2026-12-18 | Fecha o Marco 1 (§8): validação numa VM Linux em *bridge* com o mesmo número de aparelhos da v0.8.5; itens entregues marcados e pendências (Sondar portas, Exportar CSV, avisos/sino, favoritos e edição) levadas adiante; §9 registra a premissa de `NET_RAW` como validada em amd64. |
| 2.12 | 2026-12-18 | Coleta do roteador (Marco 3, PR 2): §3.2 descreve o `ROUTER_CHECK`/`ROUTER_RESULT` (UPnP IGD só leitura, DNS do `resolv.conf` + PTR, IP público atrás de `internet_lookup_enabled`), §5 a migration `0007_roteador`, §6.2 a nova chave da política local. |
| 2.13 | 2026-12-18 | Ação `network.manage` (só admin) para renomear a rede, com `network.rename` no `AUDIT_LOG`. |
| 2.14 | 2026-12-18 | Centro de Riscos (Marco 3, PR 3): §2 move a consulta ao Shodan InternetDB do agente para o servidor (o agente só descobre o IP público); §3.2 descreve o `RISK_CHECK`/`RISK_RESULT` e as 8 checagens; §3.3 a tela *Riscos da rede*; §6.2 e §6.3 o `RISK_CHECK` assinado e a ação `internet.consent` (só admin); §8 marca a coleta do roteador e o Centro de Riscos. Sem migration: estado em `SETTINGS` (`risk_run.*`, `inet_last.*`, `inet_consent.*`). |
| 2.15 | 2026-12-18 | Tela Roteador (Marco 3, PR 4): §3.3 descreve as seis caixas, *Marcar como esperado* no DNS, a conferência manual de WPS/WPA e a ajuda "?"; §8 marca o item. Sem migration. |
| 2.16 | 2026-12-18 | Indicadores (Marco 3, PR 5): §3.3 descreve a foto diária, as contas e a tela; §5 a migration `0008_indicadores`; §8 marca o item. Variável `TZ` no compose. |
| 2.17 | 2026-12-18 | Rede de visitantes pela 2ª interface (Marco 3, PR 6): §3.2 descreve o `ISOLATION_TEST`, §3.3 a tela, §5 a migration `0009_visitantes`, §6.2 a chave `guest_interfaces`, §8 marca o item e separa o agente efêmero. |
| 2.18 | 2026-12-18 | Senha mínima de 8 caracteres (antes 10), a pedido do André (§6.3). |
| 2.19 | 2026-12-18 | DNS real em host com systemd-resolved (`ASM_RESOLVED_DIR`, montado pelo `make up`); tela Roteador separa "desligada no agente" de "Shodan sem resposta" (§3.2). |
| 2.20 | 2026-12-19 | Comparar com DHCP (Marco 4, PR 1): §3.3 descreve a leitura da lista do roteador, o cruzamento e a cobertura; §8 marca o item. Sem migration. |
| 2.21 | 2026-12-19 | Motor do Guia do técnico (Marco 4, PR 2): §3.1 descreve etapas, critérios, pulos, senhas e a conclusão com foto; §5 a migration `0010_guia`; §6.3 a ação `guide.run`. |
| 2.22 | 2026-12-19 | Tela do Guia do técnico (Marco 4, PR 3): §3.3 descreve etapas, critérios, botões, conclusão e selo; §8 marca o item. Leitor do Comparar com DHCP conferido com o código da v0.8.5 (MAC de 1 dígito, linha só com IP exige IP privado). Sem migration. |
| 2.23 | 2026-12-19 | Relatório A4 do Guia (Marco 4, PR 4): §3.3 descreve o relatório, a rota e a pré-visualização; §8 fecha o Marco 4. Sem migration. |
| 2.24 | 2026-12-19 | Guia: aviso "Para liberar o Próximo, falta…" e ajuda "?" ao lado do Próximo (pedido do André no teste na VM). | Comparar com DHCP: sem MAC, o IP casa com o aparelho online, não com o registro antigo; aviso de linhas sem MAC. Relatório: `@page` sem margem (o navegador não põe cabeçalho/rodapé) e layout mais compacto.
| 2.25 | 2026-12-19 | Exportar CSV (inventário e Histórico) com as colunas da v0.8.5: §3.3 descreve o arquivo, as divergências e a auditoria `csv.export`. Sem migration. |
| 2.26 | 2026-12-19 | Atualizar fabricantes: base OUI movida para `proto/oui` (agente e servidor), §2 e §3.3 descrevem o download com permissão (IEEE, reserva do projeto), a importação de arquivo, a validação e o recálculo; auditoria `oui.update`. Sem migration. |
| 2.27 | 2026-12-19 | Atualizar fabricantes automaticamente a cada 15 dias (§3.3): interruptor ligado por padrão, nova tentativa em 1 dia após falha, selo *falhou* na barra lateral, auditoria `oui.auto` e `oui.update_failed`. Sem migration. |
| 2.28 | 2026-12-19 | Guia: selo e faixa de retorno verdes só com 10/10; com pendência ficam laranja (decisão do André). |
| 2.49 | 2026-12-21 | Separação entre locais: identificação do roteador única por local e origens autorizadas do roteador movido (§5, migration `0017_roteador_por_local`). |
| 2.42 | 2026-12-20 | Usuários e acesso (§6.3): o dono cria usuários pela interface, com papel por rede, desativação, redefinição e troca de senha obrigatória no primeiro acesso; §5 a migration `0014_usuarios`. Senha mínima de 12 caracteres (antes 8), a pedido do André. |
| 2.43 | 2026-12-20 | Marco 2, PR 2: *Gerenciar locais* (lista com cor e contagem, ficha com contato, endereço e notas, arquivar/desarquivar, apelido dos roteadores, criar rede só para o dono) e seletor de locais no topo com o estado do agente de cada local; rotas `/api/sites` (§8). Sem migration. Paridade com `LocationsWindow`/`ShowLocationMenu` da v0.8.5, sem o modo *Aqui agora*. |
| 2.44 | 2026-12-20 | Marco 2, PR 3: roteador novo, substituído e mover (§8). Migration `0015_roteador_confirmado` (`routers.confirmed_at`; o primeiro roteador do local entra confirmado, os seguintes geram o aviso). Rotas `POST /api/sites/{id}/routers/{rid}/confirm`, `/replace` e `/move` (admin; mover exige admin nos dois locais), auditoria `router.confirmed`, `router.replaced`, `router.moved`. Decisão do André: *dados seguem o roteador* (o agente que enxerga um roteador movido atende o destino; *Agentes deste local* mostra esse agente sem *Remover*). Eventos de rede antigos ficam no local de origem (tabela só de acréscimo). |
| 2.45 | 2026-12-20 | Marco 2, PR 4 (`AGENT_SCOPES`): `ScanScope.vlan_id` opcional no v1 (lido de `/proc/net/vlan/config` ou do nome `eth0.20`/`vlan20`) gravado em `AGENT_SCOPES.vlan_id`; variável `ASM_AGENT_SCOPES` do agente (interfaces e sub-rede por interface, validadas contra `allowed_cidrs`, `denied_cidrs` e `guest_interfaces` na partida); *Gerenciar locais* mostra por qual agente, interface e VLAN cada roteador é visto; roteadores criados na primeira rodada de um local entram confirmados (§8). |
| 2.46 | 2026-12-21 | Marco 2, PR 5: tela **Auditoria** (dono vê tudo, admin de local vê os seus), `GET /api/audit` com filtros e paginação, `GET /api/audit.csv` com os mesmos filtros (§6.3, §8). Sem migration. |
| 2.47 | 2026-12-21 | Marco 2, PR 6: versão dos agentes comparada com a do servidor, faixa *Agente desatualizado* (§6.5); purga diária de `AUDIT_LOG` e `API_USAGE` com mais de 2 anos (migration `0016`); histórico de aparelhos e aparelhos sumidos sem expiração, por decisão do André (§6.6, §8). |
| 2.48 | 2026-12-21 | Limites de login (§6.3): por conta + IP, por IP e por conta, contados antes de conferir a senha; IP de onde o usuário já entrou não é trancado por ataque de fora; `ASM_TRUST_PROXY` passa a usar o último IP do `X-Forwarded-For`. |
| 2.50 | 2026-12-21 | Renovação automática do certificado do agente (§6.2, item 1): `POST /v1/renew` no último terço da validade. |
| 2.51 | 2026-12-22 | Ajustes do servidor inteiro (Parâmetros e base de fabricantes) só para o `owner`; antes, o `admin` de qualquer rede também mudava. |
| 2.52 | 2026-12-22 | §3.1: tipo detectado mais estável ("Computador" e "Computador ou NAS" não se alternam mais) e Macs reconhecidos pelo modelo do mDNS (`am`, `rpmd`) ou pelas portas 5000, 7000 e 137/udp. |
| 2.53 | 2026-12-22 | §3.1: vários IPs com o mesmo MAC viram aparelhos separados (`inventory/samemac.go`), `alt_macs` opcional no `SCAN_RESULT` e `same_mac` na lista de aparelhos. |
| 2.54 | 2026-12-22 | §3.1: aparelho com várias placas de rede (`inventory/cards.go`), sugestão de juntar quando duas placas respondem pelo mesmo IP e `cards` na lista de aparelhos; §5: migration `0018_varias_placas` (`DEVICE_CARDS`, `MAC_OVERLAPS`). |
| 2.56 | 2026-12-22 | §3.2: teste da rede de visitantes na mesma faixa e no mesmo roteador da principal (SSID, ARP como vazamento, conferência de quem está no ar pelo cabo). |
| 2.57 | 2026-12-23 | §3.3: *Varrer agora* deixa de mandar sub-redes; sondagem de portas, Centro de Riscos e teste de visitantes só miram os roteadores da última varredura do agente (antes, uma rede onde o computador já não está fazia o agente recusar o comando inteiro). |
| 2.70 | 2027-01-01 | Fonte e tamanho do texto saem da barra superior e viram a aba *Fonte e tamanho* de Ajustes, §3.3. Continua preferência de cada usuário (`ui.font`, `ui.zoom`), aberta a todos os papéis. |
| 2.69 | 2027-01-01 | *Prioridades*: fila do que corrigir primeiro por regra fixa, sem IA (árvore SSVC da CISA + criticidade informada), tela nova, etiqueta na lista e fontes EPSS e registros CVE, com confirmação antes de sair (§2, §3.3); migration `0022_prioridades` (§5). |
| 2.68 | 2027-01-01 | Lista de aparelhos: a etiqueta *Impacto alto* (`web/src/components/Tag.tsx`) substitui o selo de criticidade alta; a regra é a mesma (Alta em qualquer das duas perguntas). Sem migration. |
| 2.66 | 2027-01-01 | *Que rede é esta?* na janela de autorização (§3.1, §3.3): roteador desconhecido vira rede separada em vez de entrar na rede do agente, com sugestão da rede que já tem o mesmo roteador e aviso na rede cujo agente está em outro lugar. Substitui a decisão de 2026-12-20; segunda e terceira entregas da decisão do André de 2027-01-01. Sem migration. |
| 2.65 | 2027-01-01 | Autorização antes da primeira varredura (§3.2, §3.3, §6.3), pedida pelo André: o agente reconhece a rede sem varrer, a interface pergunta quem autorizou e a resposta vai para a auditoria; migration `0021_autorizacao_varredura` (§5). |
| 2.64 | 2027-01-01 | Criticidade do aparelho para a empresa, informada pelo técnico em *Editar informações* (se parar e se os dados vazarem): ficha, selo na lista, busca, CSV (quatro colunas no fim) e *Exportar rede*; migration `0020_criticidade` (§5). |
| 2.63 | 2027-01-01 | Janela *Redes* no lugar de *Gerenciar locais*: a interface usa só a palavra "rede", as ações raras ficam em *Mais*, *Remover esta faixa* e escolha das faixas ao importar (§3.3). Sem migration. Primeira de três entregas da decisão do André de 2027-01-01 (separar a rede nova e perguntar uma vez); o roteador novo ainda entra na rede do agente. |
| 2.62 | 2026-12-31 | O banco do servidor usa `temp_store = MEMORY`: o container roda com a raiz só leitura e sem `/tmp`, e um comando que mexia em muitas linhas (excluir uma rede com histórico) falhava com `disk I/O error (6410)`. |
| 2.61 | 2026-12-28 | O agente guarda a repetição desligada e não varre ao ligar enquanto o servidor não a religar (§3.2). |
| 2.60 | 2026-12-28 | *Excluir rede* em *Gerenciar locais* (§3.3), com nome digitado e oferta de exportar antes; migration `0019_excluir_rede` (§5) e exceção na retenção do histórico (§6.6). |
| 2.59 | 2026-12-28 | A interface abre na última rede escolhida pelo usuário: preferência `ui.network`, devolvida como `last_network` em `GET /api/me` e no login enquanto ele tem acesso à rede. `GET /api/sites` ganha `agent_here` (rede da última varredura de um agente online), e ao entrar com outra rede aberta a tela pergunta se quer mudar. Rede sem agente aparece como *só para consulta*, sem *Varrer agora*. Sem migration. |
| 2.58 | 2026-12-25 | *Exportar rede* e *Importar rede* em *Gerenciar locais* (§3.3): arquivo `.asmrede` para levar um local a outra instalação. Sem migration. |
| 2.55 | 2026-12-22 | §3.1: conflito de IP passageiro deixa de bloquear a sugestão de juntar placas da mesma máquina. |
| 2.67 | 2027-01-01 | Janela *Novidades* na barra superior (§3.3), no desenho do app Vigia e pedida pelo André: textos em `web/src/whatsNew.ts`, em PT e EN, com o número da versão a partir da 0.1.0 (tag `v0.1.0`) e a data nos blocos anteriores. Sem migration. |
| 2.66 | 2027-01-01 | §3.3: a estrela da lista marca e desmarca o favorito (`favorite` em `PUT /api/devices/{id}`). Sem migration. |
| 2.41 | 2026-12-20 | Ajustes > Parâmetros: *Tempo de inatividade da página* (padrão 30 min; antes 12 h fixas) e *Intervalo da próxima varredura* (padrão 10 min), §3.1 e §3.2; interruptor da barra mostra "Repetir a cada N min". |
| 2.40 | 2026-12-20 | Marco 2, PR 1 (agentes remotos): §6.7 descreve `docker-compose.server.yml`, `docker-compose.agent.yml` e o `.env.agent` gerado em *Agentes deste local*; o pareamento entrega a chave de comando (campo opcional `command_pub_pem` no `EnrollResponse`, compatível com o v1); tokens no banco (migration `0013_agentes_remotos`: `pairing_tokens`, `agents.revoked_at`), remoção de agente com 403 no WebSocket; auditoria `agent.token_issued`, `agent.token_cancelled`, `agent.revoked`; §8 marca o item. Decisão do André: modelo central (todos os locais ao vivo, sem modo só leitura). |
| 2.39 | 2026-12-20 | README ganha *Acesso à internet (firewall)*: destinos de saída do servidor e do agente, para quê, quando saem, trava e o que é enviado; §2 aponta para lá. Sem mudança de código. |
| 2.38 | 2026-12-20 | Firmware do roteador × CVE (NVD) e KEV (CISA): §2 acrescenta o KEV e a confirmação antes de sair; §3.3 descreve `fwvuln`, as rotas `router/firmware` e `router/vulns(/preview)`, os estados, os achados `router_kev`/`router_cve` e o selo KEV no Analisar e no Shodan; §8 marca o item. Sem migration: `SETTINGS` (`router_fw.*`, `router_vulns.*`) e `NVD_CACHE` (`cpe:*`, `cves-cpe:*`, `kev:catalog`). `ASM_KEV_URL` só para testes. |
| 2.37 | 2026-12-20 | Indicadores por semana (segunda a domingo) em vez de por dia: §3.3 descreve o agrupamento na leitura (estado = última foto da semana, resolvidos/novos somados), 8 semanas no painel; §8 atualizado. Sem migration. |
| 2.36 | 2026-12-20 | §3.2: janela *Portas de cada modo* no Sondar portas, campo `group` no catálogo e `web/src/probePorts.json` conferido pelo `TestWebPortList`. |
| 2.35 | 2026-12-20 | §3.2 descreve os modos Rápido, Padrão e Profundo da sondagem de portas (`mode` no `PROBE_PORTS` e no catálogo, 247 TCP + 14 UDP no Padrão, 1 a 1024 no Profundo, tetos de tempo, lista de portas testadas por união). |
| 2.34 | 2026-12-20 | IA Claude (Marco 5, PR 5): §3.1 descreve a etapa 5 do Guia com dados reais (ligada/desligada e análises dos últimos 30 dias), §8 marca o Marco 5 como feito em código e aponta o checklist manual `docs/ai-lan-checklist.md`. |
| 2.33 | 2026-12-20 | IA Claude (Marco 5, PR 4): §3.1 descreve o Scan ativo no servidor (laço com o Claude, limites, segunda limpeza de IP/MAC, política do servidor liberando e kill-switch local decidindo), §4.3 o fluxo e as rotas reais, §6.3 a ação `active_scan.run` e a auditoria `active_scan.start/stop/done`, §8 marca o Scan ativo como feito. |
| 2.32 | 2026-12-20 | IA Claude (Marco 5, PR 3): §3 descreve o executor do Scan Ativo no agente (três verificações, lista fixa de caminhos, bloqueio da 9100, limpeza de IP/MAC) e §8 marca o executor como feito. |
| 2.31 | 2026-12-20 | §3 descreve a janela *Sondar portas* e a rota `POST /api/networks/{id}/probe` (todos os online ou só o selecionado, uma sondagem por agente por vez, auditoria `probe.requested`). |
| 2.30 | 2026-12-20 | IA Claude (Marco 5, PR 2): §3.1 descreve *Analisar aparelho* (sessão no servidor, NVD com cache, revisão do texto, resultado filtrado), §4.3 as rotas reais, §5 a migration `0012_analises`, §6.3 a ação `ai.analyze`, §6.6 o texto enviado por 90 dias e o cache do NVD. |
| 2.29 | 2026-12-20 | IA Claude (Marco 5, PR 1): §3.1 descreve o Secrets Vault implementado (chave mestra de arquivo, env ou gerada; HKDF + AES-256-GCM), as regras da chave da Anthropic e o Consumo da API; §5 a migration `0011_ia` (`API_USAGE`); §6.3 as ações `ai.*` na auditoria. |
