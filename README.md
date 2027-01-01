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
| [`docs/guias/`](docs/guias) | Guias de instalação, infraestrutura, operação e uso |

## Subir em modo standalone

Requer um **host Linux** com acesso L2 à rede monitorada (bare metal, VM em bridge ou
Raspberry Pi). No Docker Desktop (macOS/Windows) os containers sobem, mas o agente não
enxerga a LAN.

```bash
cp .env.example .env                  # ponha em ASM_TLS_SANS o IP e o nome deste host
make up                               # docker compose up -d --build, com versão e commit
curl -k https://localhost/healthz
# {"status":"ok","version":"0.0.0-dev.18","commit":"1d8a47d","time":"..."}
scripts/primeiro-acesso.sh            # cria o administrador (pede a senha sem eco)
```

O `make up` grava nas imagens a versão e o commit do checkout (`scripts/versao.sh`):
`git describe` quando há tag, senão `0.0.0-dev.<nº de commits>`, com `-dirty` se houver
alteração não commitada. Elas aparecem em **Sobre**, no `/healthz` e nos logs. Um
`docker compose up -d --build` direto continua funcionando, mas grava `dev`/`unknown`; para
usá-lo com a versão, rode antes `export $(scripts/versao.sh)`. `make version` mostra o que
será gravado. Cada versão vira uma tag de imagem nova; `docker image prune` limpa as antigas.

Depois abra `https://<IP do host>` e entre com o usuário criado. Na primeira vez o
navegador avisa que o certificado não é confiável; veja abaixo, em
[HTTPS e o certificado](#https-e-o-certificado), por que isso acontece e como aceitar. O primeiro acesso é pela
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

A interface fica em `https://<IP do host>`. Variáveis úteis: `ASM_TLS_SANS` (IPs e nomes do
host, para o certificado), `ASM_HTTPS_PORT` (padrão 443), `ASM_HTTP_PORT` (padrão 80, só
redireciona), `ASM_AGENT_PORT` (padrão 8443), `ASM_LOG_LEVEL` (`debug`, `info`, `warn`,
`error`).

O que o agente pode tocar na rede é decidido no host, em
[`deploy/agent/policy.yaml`](deploy/agent/policy.yaml): sub-redes permitidas e negadas,
limites e o kill-switch do Scan Ativo (desligado por padrão). O servidor só consegue
restringir essa política, nunca ampliar.

**Agente com várias VLANs.** O agente varre todas as interfaces do host, inclusive VLANs
802.1Q já configuradas (ex.: `eth0.20`), e cada sub-rede vira um roteador do local, com a
interface e o ID da VLAN em *Gerenciar redes*. Para escolher só algumas, ou trocar a
sub-rede padrão de uma interface (a da interface, cortada em /24 quando maior que /22), use
`ASM_AGENT_SCOPES`, com entradas separadas por vírgula: `eth0,eth0.20,eth0.30=10.0.30.0/23`.
A política local continua mandando: uma sub-rede fora de `allowed_cidrs`, dentro de
`denied_cidrs` ou numa interface de `guest_interfaces` impede o agente de subir, com a
mensagem do motivo. O agente não cria VLANs (não tem `NET_ADMIN`); isso é feito no host.

Toda a API, inclusive `GET /api/agents`, exige login. A sessão vai num cookie `HttpOnly`,
`SameSite=Strict` e `Secure` (o navegador só o envia por HTTPS).

### HTTPS e o certificado

A interface só funciona em HTTPS, para que a senha e o cookie de sessão não trafeguem
abertos na rede. Quem digitar `http://` cai na porta 80, que não mostra nada: só manda o
navegador para o mesmo endereço em `https://`.

**O certificado autoassinado (padrão).** Na primeira subida o servidor gera sozinho um
certificado e guarda no volume `asm-server-data`. Ele continua o mesmo nos restarts e
atualizações; só é refeito quando falta menos de 30 dias para vencer (vale 397 dias) ou
quando você acrescenta um IP ou nome em `ASM_TLS_SANS`. Para o certificado cobrir o
endereço que os técnicos digitam, ponha no `.env` o IP e, se houver, o nome do host,
separados por vírgula, e rode `make up`:

```bash
ASM_TLS_SANS=192.168.68.10,asm-cliente.local
```

**Por que o navegador avisa.** "Autoassinado" quer dizer que ninguém de fora garante esse
certificado: foi o próprio servidor que o criou. A conexão é criptografada do mesmo jeito,
mas o navegador não tem como saber se do outro lado está mesmo o seu servidor, então
mostra um aviso como "Sua conexão não é particular" ou "Aviso: risco potencial de
segurança". É esperado e acontece uma vez por navegador (e de novo quando o certificado é
refeito). Para aceitar:

- **Chrome e Edge:** clique em **Avançado** e depois em **Ir para … (não seguro)**.
- **Firefox:** clique em **Avançado…** e depois em **Aceitar o risco e continuar**.
- **Safari:** clique em **Mostrar detalhes** e depois em **visitar este site**; o macOS
  pode pedir a senha do usuário para gravar a exceção.

**Como ter certeza de que é o seu servidor.** Antes de aceitar, dá para comparar a
"impressão digital" do certificado. No host, rode:

```bash
docker compose exec asm-server /asm-server tls-info
```

e compare a linha `impressão digital SHA-256` com a que o navegador mostra ao clicar no
aviso ou no cadeado (em "Certificado", campo SHA-256). Se forem iguais, pode aceitar. Se
forem diferentes, não entre: alguém pode estar no meio da conexão.

**Usar um certificado próprio (opcional).** Se o cliente tem um domínio com certificado
ou uma CA interna, o aviso some nas máquinas que já confiam nessa CA. Coloque dois
arquivos PEM em [`deploy/server/tls/`](deploy/server/tls), com estes nomes:

- `cert.pem`: o certificado, com os intermediários logo depois (o "fullchain");
- `key.pem`: a chave privada, sem senha.

```bash
cp fullchain.pem deploy/server/tls/cert.pem
cp privkey.pem   deploy/server/tls/key.pem
sudo chown 10001 deploy/server/tls/cert.pem deploy/server/tls/key.pem   # usuário do servidor no container
sudo chmod 600 deploy/server/tls/key.pem
docker compose restart asm-server
docker compose exec asm-server /asm-server tls-info                     # deve dizer "tipo: próprio"
```

Os arquivos não vão para o git. O servidor também confere a pasta a cada hora, então uma
renovação do certificado entra sozinha. Para voltar ao autoassinado, apague os dois
arquivos e reinicie. Se só um dos dois estiver lá, ou se o servidor não conseguir lê-los,
ele não sobe e diz o motivo no log (`docker compose logs asm-server`).

**Atrás de um proxy reverso.** Se um proxy com TLS (Caddy, nginx, Traefik) já cuida do
HTTPS, aponte-o para a porta HTTPS do container. Use `ASM_TRUST_PROXY=1` para a auditoria
e os limites de login usarem o IP real do cliente (o último do `X-Forwarded-For`). `ASM_HTTPS_ADDR=off` serve a interface em HTTP puro e
existe só para desenvolvimento local (`make dev-demo`).

`ASM_SUPPORT_EMAIL` define o e-mail que aparece em "Relatar um problema" (botão do inseto
na barra superior). Sem ele, a janela só mostra a versão. No compose, ponha no arquivo `.env`
ao lado do `docker-compose.yml` (modelo em `.env.example`) e rode `make up`:

```bash
cp .env.example .env
sed -i 's/^ASM_SUPPORT_EMAIL=.*/ASM_SUPPORT_EMAIL=suporte@exemplo.com.br/' .env
make up
```

Para ver a interface sem uma LAN de verdade, `make dev-demo` sobe o servidor com uma rede
de demonstração em `http://127.0.0.1:8080` (usuário `admin`, senha `senha-demo-123`). Só
esse modo de desenvolvimento roda em HTTP, e só em loopback.

### Acesso à internet (firewall)

Para monitorar a rede, nada precisa sair dela: a descoberta, a sondagem e os riscos locais funcionam
sem internet. Os endereços abaixo só são usados pelas funções que dependem deles. Se o
cliente usa firewall de saída ou proxy, libere os que forem usar (todos por HTTPS, porta 443).

| Endereço | Quem acessa | Para quê | Quando sai / trava | O que é enviado |
| :--- | :--- | :--- | :--- | :--- |
| `services.nvd.nist.gov` | servidor | CVEs do NVD (NIST) para o *Analisar aparelho* e para a caixa *Firmware* da tela Roteador | Analisar: ao abrir a análise. Firmware: só depois de confirmar a janela *Procurar falhas conhecidas*. Cache de 7 dias | Só fabricante e modelo do aparelho |
| `www.cisa.gov` (reserva: `raw.githubusercontent.com`) | servidor | Catálogo KEV da CISA (falhas que atacantes já usam) | Junto com a busca do Firmware ou com *Atualizar dados das falhas*, no máximo 1 vez por dia | Nada (download) |
| `raw.githubusercontent.com` | servidor | Registro oficial de cada CVE, com a avaliação da CISA (*Prioridades*) | Só depois de confirmar a janela *Atualizar dados das falhas* | Só o código público das CVEs da fila |
| `epss.empiricalsecurity.com` | servidor | EPSS da FIRST: chance de cada falha ser atacada em 30 dias (*Prioridades*) | Junto com a linha acima | Nada (download do arquivo inteiro) |
| `api.anthropic.com` | servidor | Análise com Claude (*Analisar aparelho*, *Scan ativo*) | Só com a IA ligada em Ajustes e uma chave da Anthropic; cada envio é revisado na tela | O texto que o técnico aprovou, sem IP nem MAC |
| `internetdb.shodan.io` | servidor | Portas e falhas vistas da internet no IP público (Riscos da rede, Gerência remota) | Só com o consentimento do admin da rede em *Riscos da rede* | O IP público da rede |
| `api.ipify.org` | agente | Descobrir o IP público da rede | Só com `internet_lookup_enabled: true` em [`deploy/agent/policy.yaml`](deploy/agent/policy.yaml) (padrão: desligado) **e** o consentimento acima | Nada (só a conexão) |
| `standards-oui.ieee.org` (reserva: `raw.githubusercontent.com`) | servidor | Atualizar a base de fabricantes (MAC → fabricante) | *Atualizar fabricantes*: manual, ou automática a cada 15 dias (padrão: ligada; desliga na mesma janela) | Nada (download) |

Para testar se o host do servidor alcança esses endereços:

```bash
for h in services.nvd.nist.gov www.cisa.gov api.anthropic.com internetdb.shodan.io \
         standards-oui.ieee.org raw.githubusercontent.com epss.empiricalsecurity.com; do
  curl -s -o /dev/null -m 10 -w "%{http_code}  $h\n" "https://$h/" || echo "falhou  $h"
done
```

Qualquer código HTTP (200, 301, 403, 404) quer dizer que o endereço é alcançável. `000` ou
"falhou" quer dizer que há bloqueio. O agente só precisa alcançar o servidor (porta 8443)
e, se a consulta do IP público estiver ligada, `api.ipify.org`.

A instalação (`make up`) também baixa as imagens base (`docker.io`, `gcr.io`) e as
dependências de build (`proxy.golang.org`, `registry.npmjs.org`). Depois de instalado, o
produto não precisa mais delas.

## Servidor central e agentes remotos (vários locais)

Para atender vários clientes de um lugar só, suba só o servidor num host que os
clientes alcancem e ponha um agente em cada local.

1. No servidor, crie o `.env` com `ASM_TLS_SANS=<nome ou IP público>` e rode
   `docker compose -f docker-compose.server.yml up -d --build`. Crie o
   administrador com `ASM_COMPOSE_FILE=docker-compose.server.yml scripts/primeiro-acesso.sh`.
2. Libere a porta dos agentes (8443) no firewall. Ela precisa chegar ao servidor
   **sem proxy que termine o TLS**: os agentes usam mTLS e conferem o pin da chave
   do servidor. Atrás de um proxy reverso, use passagem TCP. O endereço que vai
   para os agentes é `wss://<1º ASM_TLS_SANS>:8443`; troque com `ASM_AGENT_PUBLIC_URL`.
3. Na interface, abra o menu da rede > **Agentes desta rede…** > **Adicionar
   agente**. A tela gera um convite de uso único (vence em 1 hora, 24 horas ou
   7 dias) já dentro do arquivo `.env.agent` e mostra os passos.
4. No computador Linux do cliente: clone este repositório, salve o `.env.agent`
   na pasta e rode
   `docker compose -f docker-compose.agent.yml --env-file .env.agent up -d --build`.

O agente entra no local do convite, guarda o próprio certificado e a chave que
assina os comandos no volume `asm-agent-data`, e o convite deixa de valer. Em
**Remover…** o agente para de conectar na hora; os aparelhos e o histórico ficam.
Para ele voltar, apague o volume (`docker compose -f docker-compose.agent.yml down -v`)
e use um convite novo.

## Desenvolvimento

Veja [CONTRIBUTING.md](CONTRIBUTING.md) para o fluxo de PR, a Definition of Done e os
comandos `make`.

## Licença e marca

O código é livre, sob a [Apache 2.0](LICENSE): qualquer pessoa pode usar, modificar e
redistribuir. O nome "ASM-Discovery" e o ícone são marcas e não vêm com a licença. Um
fork modificado precisa de outro nome. Veja [TRADEMARKS.md](TRADEMARKS.md) e
[NOTICE](NOTICE).
