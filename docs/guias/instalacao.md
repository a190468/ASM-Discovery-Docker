# Guia de instalação

Este guia leva do zero até a primeira varredura. Há dois jeitos de instalar:

| Modo | Quando usar | Arquivo |
| :--- | :--- | :--- |
| **Uma rede só** (standalone) | Um escritório, uma casa, um cliente. Servidor e agente no mesmo computador Linux, dentro da rede. | `docker-compose.yml` |
| **Servidor central + agentes** | Vários clientes ou vários locais atendidos de um lugar só. O servidor fica num host que todos alcançam; cada local tem um agente. | `docker-compose.server.yml` no servidor, `docker-compose.agent.yml` em cada local |

Dá para começar no modo de uma rede só e acrescentar agentes depois (veja
[Agente adicional](#4-agente-adicional-em-outro-computador)).

> **O que é o servidor e o que é o agente.** O **servidor** guarda o inventário, mostra a
> interface web e decide o que fazer. O **agente** é quem conversa com a rede: descobre os
> aparelhos, testa as portas e manda o resultado ao servidor. Sem agente na rede, o servidor
> não enxerga nada.

---

## 1. Requisitos

### Computador do agente (sempre dentro da rede que será monitorada)

- **Linux de verdade ligado na rede**: computador comum, Raspberry Pi (64 bits) ou máquina
  virtual com a placa de rede em modo **bridge** (ponte). O agente precisa "enxergar" a rede
  como qualquer aparelho dela.
- **Não serve:** Docker Desktop no macOS ou no Windows, nem VM com rede em NAT. Os containers
  sobem, mas o agente fica preso numa rede interna e não acha os aparelhos.
- Docker Engine com o plugin Compose v2 (`docker compose version` precisa responder).
- `git`, para baixar o projeto.
- Cabo de rede é melhor que Wi-Fi: alguns roteadores escondem aparelhos entre clientes do
  Wi-Fi.

### Computador do servidor

- Qualquer host com Docker Engine e Compose v2 (Linux recomendado). No modo de uma rede só
  é o mesmo computador do agente.
- Portas livres: **443** (interface HTTPS), **80** (só redireciona para a 443) e, se houver
  agentes em outros computadores, **8443** (agentes).
- Para o build, acesso a `docker.io`, `gcr.io`, `proxy.golang.org` e `registry.npmjs.org`.
  Depois de instalado, o produto não precisa mais deles.

> **Sobre tamanho de máquina:** ainda não medimos o consumo em redes grandes. Como
> referência, a validação de 25 aparelhos rodou numa VM Linux comum. Para redes com
> centenas de aparelhos, acompanhe o uso de memória e disco nas primeiras semanas.

### Instalar o Docker (Debian, Ubuntu, Raspberry Pi OS)

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER      # saia e entre de novo para valer
docker compose version
```

---

## 2. Modo de uma rede só (servidor + agente no mesmo host)

### 2.1 Baixar o projeto

```bash
git clone https://github.com/a190468/ASM-Discovery-Docker.git
cd ASM-Discovery-Docker
```

### 2.2 Configurar o `.env`

```bash
cp .env.example .env
nano .env
```

Preencha pelo menos:

| Variável | O que pôr | Exemplo |
| :--- | :--- | :--- |
| `ASM_TLS_SANS` | IP fixo deste host e, se houver, o nome dele, separados por vírgula. Entram no certificado HTTPS. | `192.168.68.10,asm-cliente.local` |
| `ASM_SUPPORT_EMAIL` | E-mail que aparece em "Relatar um problema" (opcional). | `suporte@empresa.com.br` |
| `TZ` | Fuso do servidor; define o "dia" nos Indicadores. Padrão `America/Sao_Paulo`. | |

> **Dê um IP fixo ao host** (reserva no DHCP do roteador). Se o IP mudar, o endereço da
> interface muda e o certificado deixa de bater.

### 2.3 Revisar a política do agente

O arquivo [`deploy/agent/policy.yaml`](../../deploy/agent/policy.yaml) decide, **no próprio
host**, o que o agente pode tocar. O servidor só consegue restringir essa política, nunca
ampliar. Os padrões já são seguros:

| Campo | Padrão | Quando mudar |
| :--- | :--- | :--- |
| `allowed_cidrs` | vazio = as redes ligadas às placas do host | Para limitar a uma faixa, ex. `["192.168.68.0/24"]` |
| `denied_cidrs` | vazio | Para proteger uma faixa sensível (automação industrial, servidores críticos) |
| `active_scan_enabled` | `false` | Só ligue se o cliente autorizou o **Scan ativo** (intrusivo) |
| `internet_lookup_enabled` | `false` | Ligue para descobrir o IP público da rede (usado em Riscos da rede e Roteador) |
| `guest_interfaces` | vazio | Se o host tem uma 2ª placa ligada na rede de visitantes |

Um campo escrito errado faz o agente se recusar a subir, de propósito.

### 2.4 Subir

```bash
make up
```

O `make up` compila as imagens e grava nelas a versão e o commit. Na primeira vez demora
alguns minutos. Confira:

```bash
docker compose ps                      # asm-server "healthy" e asm-agent "running"
curl -k https://localhost/healthz      # {"status":"ok","version":"...",...}
```

### 2.5 Criar o administrador

```bash
scripts/primeiro-acesso.sh            # usuário "admin"; ou: scripts/primeiro-acesso.sh joao
```

O script pede a senha duas vezes, sem mostrar na tela. O primeiro administrador só pode ser
criado pela linha de comando, de propósito: assim ninguém na rede chega antes de você.
Esse usuário é o **dono do servidor** e tem acesso a todas as redes.

### 2.6 Entrar na interface

Abra `https://<IP do host>` no navegador. Na primeira vez aparece um aviso de certificado
("Sua conexão não é particular"). É esperado: o certificado foi criado pelo próprio servidor.
Antes de aceitar, se quiser ter certeza de que é o seu servidor, compare a impressão digital:

```bash
docker compose exec asm-server /asm-server tls-info
```

A linha `impressão digital SHA-256` precisa ser igual à que o navegador mostra no cadeado.
Depois aceite: no Chrome e Edge, **Avançado > Ir para … (não seguro)**; no Firefox,
**Avançado… > Aceitar o risco e continuar**; no Safari, **Mostrar detalhes > visitar este
site**.

Para não ter aviso nenhum, use um certificado próprio (veja o [Guia técnico](tecnico.md#5-certificado-https)).

---

## 3. Modo servidor central + agentes

### 3.1 No servidor

1. Baixe o projeto (passo 2.1).
2. No `.env`, `ASM_TLS_SANS` é **obrigatório**: o nome ou IP público pelo qual navegador e
   agentes chegam ao servidor. O primeiro da lista vira o endereço dos agentes.

   ```bash
   ASM_TLS_SANS=asm.empresa.com.br,203.0.113.10
   # opcional, se os agentes usarem outro endereço ou porta:
   # ASM_AGENT_PUBLIC_URL=wss://asm.empresa.com.br:8443
   ```

3. Suba só o servidor e crie o administrador:

   ```bash
   docker compose -f docker-compose.server.yml up -d --build
   ASM_COMPOSE_FILE=docker-compose.server.yml scripts/primeiro-acesso.sh
   ```

4. No firewall, libere a **443** (interface) e a **8443** (agentes).

> **A porta 8443 não pode passar por um proxy que abra o HTTPS.** Os agentes usam
> certificado de cliente (mTLS) e conferem a "impressão" da chave do servidor. Se houver
> Caddy, nginx ou Traefik na frente, use passagem TCP pura para a 8443. A interface (443)
> pode ficar atrás de um proxy HTTPS comum.

### 3.2 Em cada local

Siga a seção 4 abaixo, uma vez por local.

---

## 4. Agente adicional (em outro computador)

Use quando quiser monitorar outra rede, outro prédio ou outra VLAN que o primeiro agente não
alcança. Funciona tanto com o servidor central quanto com o modo de uma rede só.

### 4.1 Antes: o servidor precisa aceitar agentes de fora

- **Servidor central (`docker-compose.server.yml`):** já aceita. Nada a fazer.
- **Modo de uma rede só (`docker-compose.yml`):** a porta dos agentes escuta só dentro do
  próprio host. Acrescente no `.env` do servidor e suba de novo:

  ```bash
  ASM_AGENT_BIND=0.0.0.0
  ASM_TLS_SANS=192.168.68.10          # precisa ter o IP que o agente novo alcança
  ```

  ```bash
  make up
  ```

Teste do computador do agente: `nc -zv <IP do servidor> 8443` precisa dizer "succeeded"
ou "open".

### 4.2 Gerar o convite na interface

1. Se o agente vai cobrir um **local novo**, crie o local antes: clique no seletor de rede
   na barra superior > **Gerenciar locais…** > **+ Nova rede**.
2. Escolha o local no seletor de rede, abra o mesmo seletor e clique em **Agentes deste local…**
   (só aparece para quem é administrador do local)
3. Clique em **Adicionar agente**, dê um nome para lembrar (ex.: "Raspberry da recepção") e
   escolha quanto tempo o convite vale (1 hora, 24 horas ou 7 dias).
4. Clique em **Gerar convite**. A tela mostra o texto do arquivo `.env.agent` e o botão
   **Baixar .env.agent**.

O `.env.agent` traz três linhas:

| Linha | O que é |
| :--- | :--- |
| `ASM_SERVER_URL` | Endereço do servidor para agentes (`wss://…:8443`) |
| `ASM_SERVER_PIN` | "Impressão" da chave do servidor. O agente só conversa com esse servidor. |
| `ASM_PAIRING_TOKEN` | O convite: vale **uma vez**, tem prazo e já diz o local. |

> **Trate o convite como senha.** Quem tiver o texto consegue ligar um agente nesse local até
> ele ser usado. Mande só para quem vai instalar. Um convite não usado pode ser cancelado na
> mesma tela, em **Convites ainda não usados**.

### 4.3 Ligar o agente no computador do local

Num Linux ligado na rede do local (requisitos da seção 1):

```bash
git clone https://github.com/a190468/ASM-Discovery-Docker.git
cd ASM-Discovery-Docker
# copie o .env.agent gerado para esta pasta (scp, pendrive, colar no nano)
nano deploy/agent/policy.yaml          # revise a política local (seção 2.3)
docker compose -f docker-compose.agent.yml --env-file .env.agent up -d --build
docker compose -f docker-compose.agent.yml logs -f    # Ctrl+C para sair
```

No primeiro contato o agente troca o convite por um certificado próprio e recebe a chave que
assina os comandos. Os dois ficam no volume `asm-agent-data`, e o convite deixa de valer.
Você pode apagar o `.env.agent` depois que o agente aparecer conectado.

### 4.4 Conferir

- Em **Agentes deste local** o agente aparece como **Conectado**, com a versão.
- Em **Gerenciar locais** o local mostra a bolinha verde **Agente online**.
- Abre a pergunta **Você tem autorização para varrer esta rede?**. Nada é varrido até você
  responder ([Guia de uso](uso.md#antes-da-primeira-varredura)).
- Poucos minutos depois de autorizar, a primeira varredura chega e a lista de aparelhos enche.
- Se o agente achar um roteador que o servidor não conhece, aparece o aviso **Roteador novo
  neste local**: confirme o local certo ou mova o roteador.

Se não conectar, veja [Agente não conecta](tecnico.md#agente-não-conecta) no Guia técnico.

### 4.5 Várias VLANs com um agente só

Um agente cobre várias VLANs quando o host dele está ligado a todas elas, numa porta *trunk*
do switch. O agente **não cria VLANs** (não tem permissão para isso): elas são configuradas
no Linux do host. Cada sub-rede encontrada vira um roteador do local, com a interface e o
número da VLAN em **Gerenciar locais…**

**1. Criar as VLANs no host** (exemplo: VLANs 20 e 30 na `eth0`, Debian/Ubuntu com
NetworkManager):

```bash
sudo nmcli con add type vlan con-name vlan20 dev eth0 id 20 ipv4.method auto
sudo nmcli con add type vlan con-name vlan30 dev eth0 id 30 ipv4.method auto
ip -br addr                      # eth0.20 e eth0.30 precisam aparecer com IP
```

O host precisa de um IP em cada VLAN (DHCP ou fixo) para o agente varrer.

**2. Escolher o que o agente varre (opcional).** Sem nada, o agente varre **todas** as
interfaces do host. Para escolher, acrescente `ASM_AGENT_SCOPES` no `.env.agent` (agente
remoto) ou no `.env` (modo de uma rede só), com as interfaces separadas por vírgula:

```bash
ASM_AGENT_SCOPES=eth0,eth0.20,eth0.30=10.0.30.0/23
```

| Entrada | Quer dizer |
| :--- | :--- |
| `eth0` | Varre a rede da `eth0` |
| `eth0.20` | Varre a VLAN 20 |
| `eth0.30=10.0.30.0/23` | Varre a VLAN 30, mas nesta faixa, em vez da padrão |

A faixa padrão de cada interface é a dela, cortada em /24 quando for maior que /22. Use
`interface=faixa` quando a VLAN for maior e você quiser varrer tudo.

**3. Subir de novo:**

```bash
docker compose -f docker-compose.agent.yml --env-file .env.agent up -d   # agente remoto
make up                                                                  # modo de uma rede só
docker compose -f docker-compose.agent.yml logs asm-agent | grep -i scope
```

**A política local continua mandando.** Se uma faixa ficar fora de `allowed_cidrs`, dentro de
`denied_cidrs`, ou se a interface estiver em `guest_interfaces`, o agente **não sobe** e o
log diz o motivo. Uma interface listada que não existe no host só gera um aviso no log.

---

## 5. Conferência final (checklist)

- [ ] `docker compose ps` mostra o servidor `healthy` e o agente `running`.
- [ ] `https://<IP>` abre e o login funciona.
- [ ] O cartão no rodapé da barra lateral diz **Agente online**.
- [ ] A pergunta de autorização foi respondida (**Autorizar varredura** mostra
      *Autorizada*).
- [ ] **Varrer agora** traz aparelhos e o log da sessão (rodapé) mostra "N aparelhos
      responderam".
- [ ] A quantidade de aparelhos bate, mais ou menos, com a lista do roteador
      (**Comparar com DHCP** confere isso).
- [ ] Alguns minutos depois, os aparelhos mostram portas (chips verdes e azuis).
- [ ] O volume `asm-server-data` entrou no backup (veja o [Guia técnico](tecnico.md#3-backup-e-restauração)).

---

## 6. Desinstalar

```bash
docker compose down            # para e remove os containers; os dados ficam nos volumes
docker compose down -v         # também apaga os volumes: inventário, histórico e chaves
```

Para um agente remoto: `docker compose -f docker-compose.agent.yml down -v`, e depois
**Remover…** em Agentes deste local, para o servidor recusá-lo se ele voltar.
