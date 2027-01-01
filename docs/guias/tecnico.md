# Guia técnico (operação e manutenção)

Para quem mantém o servidor e os agentes funcionando: rotinas, comandos e o que fazer
quando algo dá errado. Para instalar, veja o [Guia de instalação](instalacao.md).

Nos comandos abaixo, `docker compose` vale para o modo de uma rede só. No servidor central,
acrescente `-f docker-compose.server.yml`; num agente remoto, `-f docker-compose.agent.yml`.
Rode tudo dentro da pasta do projeto.

---

## 1. Rotina

| Quando | O quê | Como |
| :--- | :--- | :--- |
| Toda semana | Ver se os agentes estão online | Seletor de rede > **Gerenciar redes…** (bolinha verde em cada local) |
| Toda semana | Ver se há atualização | `git fetch && git log --oneline HEAD..origin/main` |
| Todo dia (automático) | Backup do volume do servidor | Seção 3, num `cron` |
| Todo mês | Conferir o espaço em disco | `docker system df` e `df -h` |
| A cada 30 dias por rede | Refazer o **Guia do técnico** | O selo fica laranja quando a verificação vence |

---

## 2. Atualizar

### Servidor (e agente local, no modo de uma rede só)

```bash
cd ASM-Discovery-Docker
git pull
make up                        # recompila e sobe; a versão nova aparece em Sobre
docker compose ps              # asm-server "healthy"
```

Ao subir, o servidor aplica as mudanças de banco pendentes e, antes disso, grava uma cópia
`asm.db.v<versão>.bak` no mesmo volume. Para ver ou desfazer:

```bash
docker compose run --rm asm-server migrate status
docker compose run --rm asm-server migrate down     # volta uma versão (com backup antes)
```

### Agente remoto

```bash
cd ASM-Discovery-Docker
git pull
docker compose -f docker-compose.agent.yml --env-file .env.agent up -d --build
```

O agente guarda a identidade no volume, então não precisa de convite novo. Se o
`.env.agent` já foi apagado, crie um arquivo com só `ASM_SERVER_URL` e `ASM_SERVER_PIN`
(os mesmos de antes), sem o convite. Servidor e agente conversam mesmo em versões
diferentes; atualize o servidor primeiro.

---

## 3. Backup e restauração

O que importa é o volume **`asm-server-data`**: banco, certificados, chave de comando e
chave mestra. Sem ele, todos os agentes precisam ser pareados de novo.

### Backup

```bash
docker compose stop asm-server           # cópia consistente do SQLite (para alguns segundos)
docker run --rm \
  -v asm-discovery_asm-server-data:/data:ro \
  -v "$PWD/backups":/backup \
  alpine tar czf /backup/asm-server-data-$(date +%F).tgz -C /data .
docker compose start asm-server
```

O nome do volume tem o prefixo do projeto (`asm-discovery_`). Confira com
`docker volume ls | grep asm`.

> **Guarde o backup longe do servidor** e trate como segredo: ele tem a chave privada da CA
> interna e a chave que assina os comandos. Quem tiver o arquivo consegue se passar pelo
> servidor para os agentes. Se usar `ASM_MASTER_KEY_FILE`, guarde esse arquivo em outro lugar;
> sem ele, a chave da Anthropic guardada no banco não pode ser lida (basta colar de novo).

### Restaurar

```bash
docker compose down
docker volume rm asm-discovery_asm-server-data
docker volume create asm-discovery_asm-server-data
docker run --rm \
  -v asm-discovery_asm-server-data:/data \
  -v "$PWD/backups":/backup:ro \
  alpine sh -c 'tar xzpf /backup/asm-server-data-AAAA-MM-DD.tgz -C /data'
make up
```

Os agentes reconectam sozinhos, porque a CA e a chave são as mesmas.

---

## 4. Usuários e senhas

| Papel | O que pode |
| :--- | :--- |
| **Dono do servidor** | Tudo, em todas as redes, e é o único que vê **Usuários e acesso**. Criado só pela linha de comando. |
| **Administrador** (por rede) | Tudo na rede, inclusive aprovar a lista de aparelhos, gerar convites de agente e renomear a rede |
| **Técnico** (por rede) | Varre, sonda e edita aparelhos, mas não aprova |
| **Leitura** (por rede) | Só olha |

- **Adicionar alguém:** barra lateral > **Usuários e acesso** > **+ Adicionar usuário**.
  Defina uma senha inicial e entregue pessoalmente; no primeiro acesso a pessoa troca.
- **Saiu da equipe:** **Desativar**. O login para na hora e o histórico do que a pessoa fez
  fica.
- **Senha esquecida** (inclusive do dono):

  ```bash
  docker compose exec asm-server /asm-server admin reset-password --username <usuário>
  ```

- **Outro dono:** `scripts/primeiro-acesso.sh <novo-usuário>`.
- **Quem fez o quê:** barra lateral > **Auditoria** (dono e administradores; cada
  administrador vê só os locais que administra). Filtre por local, ação, pessoa e período e
  use **Exportar CSV** para guardar ou mandar a alguém. Os registros ficam 2 anos.
- **Tempo de sessão:** engrenagem > **Ajustes** > **Parâmetros** > *Tempo de inatividade da
  página* (padrão 30 min). Vale para todos; só o dono do servidor muda.

---

## 5. Certificado HTTPS

- **Ver o certificado em uso:** `docker compose exec asm-server /asm-server tls-info`
  (tipo, validade, nomes cobertos e impressão digital).
- **Acrescentar um IP ou nome:** inclua em `ASM_TLS_SANS` no `.env` e rode `make up`. O
  certificado autoassinado é refeito, e os navegadores pedem para aceitar de novo.
- **Usar um certificado próprio** (some o aviso do navegador):

  ```bash
  cp fullchain.pem deploy/server/tls/cert.pem
  cp privkey.pem   deploy/server/tls/key.pem
  sudo chown 10001 deploy/server/tls/*.pem
  sudo chmod 600 deploy/server/tls/key.pem
  docker compose restart asm-server
  docker compose exec asm-server /asm-server tls-info   # "tipo: próprio"
  ```

  O servidor confere a pasta a cada hora, então a renovação entra sozinha. Esse certificado
  vale só para a interface; a porta dos agentes continua com a CA interna.

---

## 6. Agentes

- **Ver todos:** seletor de rede > **Gerenciar redes…**; os de uma rede, em **Agentes desta
  rede…**.
- **Tirar um agente:** **Remover…** em Agentes desta rede. Ele para de conectar na hora; os
  aparelhos e o histórico ficam. No host do agente: `docker compose -f docker-compose.agent.yml down -v`.
- **Parear de novo** (servidor reinstalado sem backup, agente removido): no host do agente,
  `docker compose -f docker-compose.agent.yml down -v`, gere um convite novo e suba de novo.
- **Certificado do agente:** vale 365 dias e se renova sozinho, a partir de uns 4 meses antes
  de vencer. Não precisa fazer nada, desde que o agente e o servidor estejam atualizados e o
  agente consiga falar com o servidor nesse período. Se o agente ficar desligado até o
  certificado vencer, o log dele diz *o certificado do agente venceu*: pareie de novo.
- **Host do agente roubado ou copiado:** use **Remover…** na hora. O certificado se renova,
  então não conte com o vencimento para cortar o acesso.
- **Mudar o que o agente pode tocar:** edite `deploy/agent/policy.yaml` no host do agente e
  rode `docker compose -f docker-compose.agent.yml restart`. O servidor não consegue ampliar
  essa política.
- **Ligar o Scan ativo num local:** `active_scan_enabled: true` na política daquele agente.
  Só com autorização escrita do cliente: o Scan ativo conversa com os serviços dos aparelhos.
- **Agente não varre ("Aguardando autorização"):** a rede em que ele está é nova, ou o roteador
  foi trocado. Responda na faixa amarela ou em **Autorizar varredura**. Um agente de versão anterior não conhece
  essa pergunta e ainda varre uma vez ao ligar (o servidor descarta o resultado): atualize os
  agentes antes de levá-los a uma rede nova.
- **Agente desatualizado:** quando um agente está numa versão anterior à do servidor, aparece
  a faixa **Agente desatualizado** e o selo *desatualizado* em Agentes desta rede, com o
  comando de atualização. Atualize como na seção 2.
- **Várias VLANs:** veja [Instalação §4.5](instalacao.md#45-várias-vlans-com-um-agente-só).
- **Intervalo da varredura:** engrenagem > **Ajustes** > **Parâmetros** (padrão 10 min, de
  5 min a 24 h; só o dono do servidor muda). Vai na hora para os agentes conectados.

### Ligar uma placa Wi-Fi na rede de visitantes

Para o teste de **Rede de visitantes**, num host com systemd-networkd e `wpa_supplicant` (Ubuntu
Server). O exemplo usa a `wlo1`; a rede principal continua no cabo. Tudo fica em `/run` e some ao
reiniciar.

1. Avise o agente **antes** de conectar, para ele não varrer essa rede. No `deploy/agent/policy.yaml`,
   `guest_interfaces: ["wlo1"]`, e depois `docker compose restart asm-agent`.
2. Feche a entrada por ela, para os visitantes não alcançarem o servidor. O teste funciona mesmo
   assim, porque lê as respostas antes do firewall:

   ```bash
   sudo iptables -t raw -I PREROUTING -i wlo1 -j DROP
   ```

3. Conecte. O primeiro comando espera a senha do Wi-Fi, sem mostrar nada; digite e tecle Enter:

   ```bash
   sudo sh -c 'umask 077; wpa_passphrase "NOME_DO_WIFI" > /run/visitantes.conf'
   sudo mkdir -p /run/systemd/network
   sudo tee /run/systemd/network/05-visitantes.network >/dev/null <<'EOF'
   [Match]
   Name=wlo1
   [Network]
   DHCP=ipv4
   LinkLocalAddressing=no
   IPv6AcceptRA=no
   [DHCPv4]
   RouteMetric=600
   UseDNS=no
   EOF
   sudo networkctl reload
   sudo wpa_supplicant -B -i wlo1 -c /run/visitantes.conf -P /run/visitantes.pid
   sleep 15; ip -br addr show wlo1; ip route show default
   ```

   A `wlo1` precisa ter IP e uma rota padrão com métrica maior que a do cabo.
4. Na tela **Rede de visitantes**: digite o nome do Wi-Fi, **Verificar interface** e **Testar**.
5. Desfaça:

   ```bash
   sudo pkill -f '/run/[v]isitantes.conf'
   sudo rm -f /run/visitantes.conf /run/visitantes.pid /run/systemd/network/05-visitantes.network
   sudo networkctl reload
   sudo ip addr flush dev wlo1
   sudo iptables -t raw -D PREROUTING -i wlo1 -j DROP
   ```

---

## 7. Logs e diagnóstico

```bash
docker compose ps
docker compose logs -f asm-server
docker compose logs -f asm-agent
curl -k https://localhost/healthz
docker compose exec asm-server /asm-server version
```

Para mais detalhe, `ASM_LOG_LEVEL=debug` no `.env` (ou no `.env.agent`) e suba de novo.
Volte para `info` depois: o modo `debug` escreve muito.

Na interface, o **Log da sessão** (rodapé da tela Aparelhos) diz o que a última varredura e a
última sondagem fizeram, e o sino na barra superior mostra os eventos das últimas 24 h ou 7
dias. **Relatar um problema** (inseto) junta a versão e o contato de suporte.

---

## 8. Problemas comuns

### Agente não conecta

| Sinal | Causa provável | O que fazer |
| :--- | :--- | :--- |
| Log do agente: `connection refused` ou tempo esgotado | Porta 8443 fechada ou só em loopback | No standalone, `ASM_AGENT_BIND=0.0.0.0` no `.env` do servidor; libere a 8443 no firewall. Teste com `nc -zv <servidor> 8443` |
| Log do agente: erro de pin ou de certificado | Proxy abrindo o TLS no meio, ou servidor reinstalado | Passagem TCP no proxy; se o servidor mudou, `down -v` no agente e convite novo |
| Convite recusado | Convite vencido, já usado ou cancelado | Gere outro em Agentes desta rede |
| Agente removido tenta voltar (403) | Foi removido na interface | `down -v` no agente e convite novo |
| "Falta configurar o endereço deste servidor" ao gerar convite | Sem `ASM_TLS_SANS` nem `ASM_AGENT_PUBLIC_URL` | Preencha no `.env` do servidor e suba de novo |
| Agente nem sobe; log fala da política | Campo escrito errado no `policy.yaml` | Corrija o campo citado no log |

### Varredura acha poucos aparelhos ou nenhum

| Causa | Como saber | O que fazer |
| :--- | :--- | :--- |
| Docker Desktop ou VM em NAT | O agente só acha o próprio host | Linux de verdade ou VM em bridge |
| Wi-Fi com isolamento de clientes | Pelo cabo aparece muito mais | Agente no cabo |
| `allowed_cidrs` estreito demais, ou faixa em `denied_cidrs` | Log do agente cita a política | Ajuste o `policy.yaml` |
| Rede maior que /22 | O agente varre só a /24 do próprio host, como a v0.8.5 | Liste as faixas em `allowed_cidrs` |
| Aparelhos dormindo (celulares com tela apagada) | Aparecem e somem | Normal; **Comparar com DHCP** mostra quem o roteador conhece |

### Interface

| Sinal | O que fazer |
| :--- | :--- |
| Aviso de certificado de novo | O certificado foi refeito (IP novo em `ASM_TLS_SANS` ou renovação). Confira a impressão digital com `tls-info` e aceite |
| Servidor não sobe depois de pôr certificado próprio | Falta `cert.pem` ou `key.pem`, ou a permissão não deixa ler. O motivo está em `docker compose logs asm-server` |
| Aparelhos todos cinza ("desconhecido") | O agente está offline. Nada saiu da rede; quando ele voltar, o buffer chega |
| "Sai sozinho" no meio do trabalho | Tempo de inatividade em Ajustes > Parâmetros |
| Análise com Claude não aparece | Falta a chave da Anthropic em engrenagem > Ajustes > Análise com Claude, ou o servidor não alcança `api.anthropic.com` |
| Scan ativo "recusado pelo agente" | `active_scan_enabled: false` na política daquele agente |

### Banco

- **Disco cheio:** `docker system df`; apague imagens antigas com `docker image prune`
  (cada versão vira uma tag nova).
- **Voltar uma atualização:** `migrate down` (seção 2) e `git checkout <versão anterior>`
  seguido de `make up`. Os arquivos `asm.db.v<N>.bak` no volume são as cópias de antes de
  cada mudança de banco.

---

## 9. Validação numa rede real

Depois de uma instalação nova ou de uma mudança grande, rode o checklist de
[`docs/discovery-lan-checklist.md`](../discovery-lan-checklist.md) (descoberta e portas) e, se
usar a IA, o de [`docs/ai-lan-checklist.md`](../ai-lan-checklist.md).
